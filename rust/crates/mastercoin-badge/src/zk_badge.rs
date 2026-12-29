//! Mode B — L2 Private Zero-Knowledge `MSC` Tier Badge (`Bulletproofs` + Dual-Key Linkable Ring).
//!
//! Proves in zero knowledge — with **zero exact balance leakage** and **zero note/address
//! deanonymization** — that the holder controls one shielded Property `1` (`MSC`) note
//! `(PK_l, C_l)` in a public anonymity ring `[(PK_i, C_i)]_{i=0..N-1}` such that:
//! 1. `C_l = v_l * H_msc + r_l * G` with `v_l >= tier_willets` (proved via a 64-bit
//!    Bulletproofs range proof on `C_delta = (v_l - tier_willets) * H_msc + r_delta * G`
//!    and a simultaneous ring proof that `D_l = C_l - (C_delta + tier_willets * H_msc) = (r_l - r_delta) * G`),
//! 2. `PK_l = sk_l * G` at the **exact same secret index `l`** (preventing mix-and-match
//!    pairing of a small holder's key with a whale's commitment), AND
//! 3. `I_scope = sk_l * U_scope` is the holder's deterministic, cross-scope-unlinkable
//!    anti-Sybil nullifier for `(scope_id, epoch)`.

use std::collections::BTreeSet;

use mastercoin_shielded::bulletproofs::{
    prove_bulletproof_64_with_base, verify_bulletproof_64_with_base, BulletproofRangeProof,
};
use mastercoin_shielded::secp256k1::{
    asset_generator, ct_select_point, ct_select_scalar, hash_scalar, hash_to_curve, mul_g_ct,
    pedersen_commit_asset, point_add_ct, point_sub, random_scalar_from_urandom, scalar_mul_ct,
    zeroize_u64s, AffinePoint, Scalar,
};
use mastercoin_shielded::zeroize::ct_eq_bytes;

#[inline(always)]
fn ct_eq_usize(a: usize, b: usize) -> u64 {
    let d = (a ^ b) as u64;
    let nz = (d | d.wrapping_neg()) >> 63;
    core::hint::black_box(1u64 ^ nz)
}

/// Division-free, branchless `(idx + 1) % len` for `0 <= idx < len`
/// (mirrors `surjection.rs`; `% len` would lower to a hardware `div`).
#[inline(always)]
fn wrap_inc_ct(idx: usize, len: usize) -> usize {
    let next = idx + 1;
    let diff = next ^ len;
    let nz = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
    let mask = core::hint::black_box(0usize.wrapping_sub(nz));
    next & mask
}
use mastercoin_wire::hash::sha256;
use mastercoin_wire::vote::network_tag;
use mastercoin_wire::Network;

use crate::tiers::{
    validate_handle, validate_scope_id, validate_xonly_pubkey, MscTier, MSC_PROPERTY_ID,
};

/// Minimum anonymity ring size (`>= 2` so the prover's note index is hidden).
pub const MIN_ZK_BADGE_RING_SIZE: usize = 2;

/// Maximum anonymity ring size (`1,024` notes; bounds untrusted verifier CPU/memory).
pub const MAX_ZK_BADGE_RING_SIZE: usize = 1_024;

const SCOPE_GEN_DOMAIN: &[u8] = b"MCBG-SCOPE-GEN-V1\x00";
const RANGE_CTX_DOMAIN: &[u8] = b"MCBG-BP64-CTX-V1\x00";
const TRANSCRIPT_DOMAIN: &[u8] = b"MCBG-ZK-MSG-V1\x00";
const RING_STEP_DOMAIN: &[u8] = b"MCBG-ZK-RING-V1\x00";

/// Public entry for one shielded Property `1` (`MSC`) note in a pool snapshot ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldedMscNotePublic {
    /// Compressed secp256k1 note ownership public key `PK_i = sk_i * G`.
    pub note_pk: [u8; 33],
    /// Compressed secp256k1 Pedersen commitment `C_i = v_i * H_msc + r_i * G`.
    pub value_commitment: [u8; 33],
}

/// Private witness held strictly inside the holder's local wallet to generate a ZK badge.
pub struct ShieldedMscNoteSecret {
    /// Note ownership secret key `sk_l` (`PK_l = sk_l * G`).
    pub note_sk: Scalar,
    /// Exact `MSC` note value in willets (never revealed in the badge proof).
    pub value_willets: u64,
    /// Pedersen blinding factor `r_l` (`C_l = value_willets * H_msc + r_l * G`).
    pub blinding: Scalar,
}

impl Drop for ShieldedMscNoteSecret {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.note_sk.0);
        zeroize_u64s(&mut self.blinding.0);
        self.value_willets = 0;
    }
}

impl ShieldedMscNoteSecret {
    /// Derive the public ring entry `(PK, C)` for this shielded `MSC` note.
    pub fn to_public(&self) -> Result<ShieldedMscNotePublic, String> {
        if self.note_sk.is_zero() {
            return Err("note_sk must be non-zero".to_string());
        }
        if self.blinding.is_zero() {
            return Err("blinding must be non-zero".to_string());
        }
        let pk = mul_g_ct(self.note_sk);
        let comm = pedersen_commit_asset(self.value_willets, self.blinding, MSC_PROPERTY_ID);
        Ok(ShieldedMscNotePublic {
            note_pk: pk.to_bytes(),
            value_commitment: comm.to_bytes(),
        })
    }
}

/// Domain scope binding a ZK badge to one network, forum/directory, and epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkBadgeScope {
    /// Network tag preventing cross-network nullifier reuse or replay.
    pub network: Network,
    /// Scope identifier (e.g. `forum:mastercoin-dev`, `escrow:arbiter`, `sponsor:directory`).
    pub scope_id: String,
    /// Epoch number (rotating `epoch` refreshes active badges and issues fresh unlinkable nullifiers).
    pub epoch: u64,
    /// Claimed minimum `MSC` tier threshold (`<= actual note balance`).
    pub tier: MscTier,
    /// Optional display handle (empty for purely pseudonymous badge).
    pub handle: String,
    /// Ephemeral x-only secp256k1 posting key delegated for signed messages under this badge.
    pub posting_pubkey_xonly: [u8; 32],
}

impl ZkBadgeScope {
    pub fn validate(&self) -> Result<(), String> {
        validate_scope_id(&self.scope_id)?;
        validate_handle(&self.handle)?;
        self.tier.validate()?;
        validate_xonly_pubkey(&self.posting_pubkey_xonly, "posting_pubkey_xonly")?;
        Ok(())
    }
}

/// Zero-knowledge proof that the holder owns a shielded `MSC` note in `ring` with
/// `balance >= scope.tier.min_willets()`, bound to a deterministic anti-Sybil nullifier
/// `scoped_nullifier` and ephemeral `scope.posting_pubkey_xonly`.
#[derive(Debug, Clone)]
pub struct ZkMscBadgeProof {
    pub scope: ZkBadgeScope,
    /// Deterministic scoped anti-Sybil nullifier `I_scope = sk_l * U_scope` (33B compressed point).
    pub scoped_nullifier: [u8; 33],
    /// Blinded excess commitment `C_delta = (v_l - tier) * H_msc + r_delta * G` (33B compressed point).
    pub delta_commitment: [u8; 33],
    /// 64-bit Bulletproofs range proof over `(C_delta, H_msc)` proving `0 <= v_l - tier < 2^64`.
    pub range_proof: BulletproofRangeProof,
    /// Ring starting challenge `c_0` (canonical big-endian scalar).
    pub c0: [u8; 32],
    /// Per-member Schnorr response `s1_i` for `(PK_i, I_scope)`.
    pub s1: Vec<[u8; 32]>,
    /// Per-member Schnorr response `s2_i` for `D_i = C_i - (C_delta + tier * H_msc)`.
    pub s2: Vec<[u8; 32]>,
}

/// Anti-Sybil nullifier tracker for a single `(scope_id, epoch)` (e.g. one forum epoch).
#[derive(Debug, Clone, Default)]
pub struct BadgeNullifierRegistry {
    seen: BTreeSet<[u8; 33]>,
}

impl BadgeNullifierRegistry {
    pub fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
        }
    }

    /// Record `nullifier` for this `(scope_id, epoch)`, returning `Err` if already claimed (Sybil).
    pub fn claim(&mut self, nullifier: [u8; 33]) -> Result<(), String> {
        if !self.seen.insert(nullifier) {
            return Err("duplicate scoped MSC badge nullifier in this scope/epoch (Sybil rejected)"
                .to_string());
        }
        Ok(())
    }

    pub fn contains(&self, nullifier: &[u8; 33]) -> bool {
        self.seen.contains(nullifier)
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Derive the scope-specific curve generator
/// `U_scope = hash_to_curve("MCBG-SCOPE-GEN-V1\0", network_tag || scope_id || epoch)`.
pub fn scope_nullifier_generator(
    network: Network,
    scope_id: &str,
    epoch: u64,
) -> Result<AffinePoint, String> {
    validate_scope_id(scope_id)?;
    let net_tag = network_tag(network);
    let mut data = Vec::with_capacity(2 + net_tag.len() + 2 + scope_id.len() + 8);
    data.extend_from_slice(&(net_tag.len() as u16).to_be_bytes());
    data.extend_from_slice(net_tag.as_bytes());
    data.extend_from_slice(&(scope_id.len() as u16).to_be_bytes());
    data.extend_from_slice(scope_id.as_bytes());
    data.extend_from_slice(&epoch.to_be_bytes());
    Ok(hash_to_curve(SCOPE_GEN_DOMAIN, &data))
}

fn validate_and_decode_ring(
    ring: &[ShieldedMscNotePublic],
) -> Result<Vec<(AffinePoint, AffinePoint)>, String> {
    if ring.len() < MIN_ZK_BADGE_RING_SIZE || ring.len() > MAX_ZK_BADGE_RING_SIZE {
        return Err(format!(
            "anonymity ring size must be in {MIN_ZK_BADGE_RING_SIZE}..={MAX_ZK_BADGE_RING_SIZE}, got {}",
            ring.len()
        ));
    }
    let mut seen_pks: BTreeSet<[u8; 33]> = BTreeSet::new();
    let mut out = Vec::with_capacity(ring.len());
    for (idx, entry) in ring.iter().enumerate() {
        if !seen_pks.insert(entry.note_pk) {
            return Err(format!("duplicate note_pk in ring at index {idx}"));
        }
        let pk = AffinePoint::from_bytes(&entry.note_pk)
            .map_err(|e| format!("invalid note_pk at ring index {idx}: {e}"))?;
        let comm = AffinePoint::from_bytes(&entry.value_commitment)
            .map_err(|e| format!("invalid value_commitment at ring index {idx}: {e}"))?;
        if pk.infinity || !pk.is_on_curve() {
            return Err(format!("off-curve or identity note_pk at ring index {idx}"));
        }
        if comm.infinity || !comm.is_on_curve() {
            return Err(format!(
                "off-curve or identity value_commitment at ring index {idx}"
            ));
        }
        out.push((pk, comm));
    }
    Ok(out)
}

fn ring_digest(ring: &[ShieldedMscNotePublic]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(8 + ring.len() * 66);
    buf.extend_from_slice(&(ring.len() as u64).to_be_bytes());
    for e in ring {
        buf.extend_from_slice(&e.note_pk);
        buf.extend_from_slice(&e.value_commitment);
    }
    sha256(&buf)
}

fn range_context(scope: &ZkBadgeScope, r_digest: &[u8; 32], scoped_nullifier: &[u8; 33]) -> Vec<u8> {
    let net_tag = network_tag(scope.network);
    let mut ctx = Vec::with_capacity(176);
    ctx.extend_from_slice(RANGE_CTX_DOMAIN);
    ctx.extend_from_slice(r_digest);
    ctx.extend_from_slice(scoped_nullifier);
    ctx.extend_from_slice(&(net_tag.len() as u16).to_be_bytes());
    ctx.extend_from_slice(net_tag.as_bytes());
    ctx.extend_from_slice(&(scope.scope_id.len() as u16).to_be_bytes());
    ctx.extend_from_slice(scope.scope_id.as_bytes());
    ctx.extend_from_slice(&scope.epoch.to_be_bytes());
    ctx.extend_from_slice(&scope.tier.min_willets().to_be_bytes());
    ctx.extend_from_slice(&(scope.handle.len() as u16).to_be_bytes());
    ctx.extend_from_slice(scope.handle.as_bytes());
    ctx.extend_from_slice(&scope.posting_pubkey_xonly);
    ctx
}

fn ring_transcript_digest(
    scope: &ZkBadgeScope,
    r_digest: &[u8; 32],
    u_scope_bytes: &[u8; 33],
    scoped_nullifier: &[u8; 33],
    delta_commitment: &[u8; 33],
) -> [u8; 32] {
    let net_tag = network_tag(scope.network);
    let mut buf = Vec::with_capacity(272);
    buf.extend_from_slice(TRANSCRIPT_DOMAIN);
    buf.extend_from_slice(r_digest);
    buf.extend_from_slice(u_scope_bytes);
    buf.extend_from_slice(scoped_nullifier);
    buf.extend_from_slice(delta_commitment);
    buf.extend_from_slice(&(net_tag.len() as u16).to_be_bytes());
    buf.extend_from_slice(net_tag.as_bytes());
    buf.extend_from_slice(&(scope.scope_id.len() as u16).to_be_bytes());
    buf.extend_from_slice(scope.scope_id.as_bytes());
    buf.extend_from_slice(&scope.epoch.to_be_bytes());
    buf.extend_from_slice(&scope.tier.min_willets().to_be_bytes());
    buf.extend_from_slice(&(scope.handle.len() as u16).to_be_bytes());
    buf.extend_from_slice(scope.handle.as_bytes());
    buf.extend_from_slice(&scope.posting_pubkey_xonly);
    sha256(&buf)
}

fn ring_step_challenge(
    msg_digest: &[u8; 32],
    l1: AffinePoint,
    r1: AffinePoint,
    l2: AffinePoint,
) -> Scalar {
    let l1_b = l1.to_bytes();
    let r1_b = r1.to_bytes();
    let l2_b = l2.to_bytes();
    hash_scalar(RING_STEP_DOMAIN, &[msg_digest, &l1_b, &r1_b, &l2_b])
}

/// Generate a true zero-knowledge `MSC` ownership tier badge for `ring[secret_index]`.
///
/// Proves `secret.value_willets >= scope.tier.min_willets()` without disclosing `secret_index`
/// or `secret.value_willets`, and emits deterministic anti-Sybil nullifier `I_scope`.
pub fn prove_zk_msc_badge(
    ring: &[ShieldedMscNotePublic],
    secret_index: usize,
    secret: &ShieldedMscNoteSecret,
    scope: ZkBadgeScope,
) -> Result<ZkMscBadgeProof, String> {
    scope.validate()?;
    let decoded = validate_and_decode_ring(ring)?;
    if secret_index >= decoded.len() {
        return Err("secret_index out of ring bounds".to_string());
    }
    if secret.note_sk.is_zero() || secret.blinding.is_zero() {
        return Err("secret note_sk and blinding must be non-zero".to_string());
    }
    let tier_w = scope.tier.min_willets();
    if secret.value_willets < tier_w {
        return Err(format!(
            "note balance {} willets is below claimed tier {} willets",
            secret.value_willets, tier_w
        ));
    }

    // Check secret matches public ring[secret_index] without a direct
    // secret-indexed read: scan every ring entry in fixed order and
    // branchlessly latch whether the selected entry matches. B-2:
    // both 33-byte fields of EVERY entry are loaded and compared with
    // `ct_eq_bytes` (fixed-iteration XOR-fold, `#[inline(never)]`)
    // joined by bitwise AND into separate bindings evaluated before
    // the AND, so no iteration short-circuits: the compiled loop
    // contains no variable-time `memcmp`, no secret-dependent branch,
    // and no entry field is touched only at the secret index.
    let expected_pub = secret.to_public()?;
    let mut selected_matches = 0u64;
    for (i, entry) in ring.iter().enumerate() {
        let sel = ct_eq_usize(i, secret_index);
        let pk_eq = u64::from(ct_eq_bytes(&expected_pub.note_pk, &entry.note_pk));
        let vc_eq = u64::from(ct_eq_bytes(
            &expected_pub.value_commitment,
            &entry.value_commitment,
        ));
        let eq = pk_eq & vc_eq;
        selected_matches |= sel & eq;
    }
    if core::hint::black_box(selected_matches) != 1 {
        return Err("secret note witness does not match ring[secret_index]".to_string());
    }

    let n = decoded.len();
    let h_msc = asset_generator(MSC_PROPERTY_ID);
    let u_scope = scope_nullifier_generator(scope.network, &scope.scope_id, scope.epoch)?;
    let u_scope_bytes = u_scope.to_bytes();
    let key_image = scalar_mul_ct(secret.note_sk, u_scope);
    if key_image.infinity || !key_image.is_on_curve() {
        return Err("degenerate key image".to_string());
    }
    let scoped_nullifier = key_image.to_bytes();

    // 1. Blinded excess delta = v_l - tier_w >= 0 + 64-bit Bulletproofs range proof
    let delta = secret.value_willets - tier_w;
    let mut r_delta = random_scalar_from_urandom();
    while r_delta.is_zero() || r_delta == secret.blinding {
        r_delta = random_scalar_from_urandom();
    }
    let c_delta = pedersen_commit_asset(delta, r_delta, MSC_PROPERTY_ID);
    let delta_commitment = c_delta.to_bytes();

    let r_digest = ring_digest(ring);
    let bp_ctx = range_context(&scope, &r_digest, &scoped_nullifier);
    let range_proof = prove_bulletproof_64_with_base(delta, r_delta, h_msc, &bp_ctx);

    // 2. Public shifted commitments D_i = C_i - (C_delta + tier_w * H_msc)
    let tier_term = scalar_mul_ct(Scalar::from_u64(tier_w), h_msc);
    let c_target = point_add_ct(c_delta, tier_term);
    let shifted_d: Vec<AffinePoint> = decoded
        .iter()
        .map(|(_, c_i)| point_sub(*c_i, c_target))
        .collect();

    // For secret_index l: D_l = (r_l - r_delta) * G
    let mut x2 = secret.blinding.sub(r_delta);
    let msg_digest = ring_transcript_digest(
        &scope,
        &r_digest,
        &u_scope_bytes,
        &scoped_nullifier,
        &delta_commitment,
    );

    // 3. Dual-key linkable AOS ring signature loop
    let mut alpha1 = random_scalar_from_urandom();
    let mut alpha2 = random_scalar_from_urandom();
    let l1_start = mul_g_ct(alpha1);
    let r1_start = scalar_mul_ct(alpha1, u_scope);
    let l2_start = mul_g_ct(alpha2);

    // PRIV-M8: sequential traversal buffers + CT scatter (as in
    // surjection.rs). Each step CT-gathers `(pk_i, d_i)` by reading
    // every `decoded` / `shifted_d` entry in fixed order, so the
    // cache-line trace neither starts at `secret_index + 1` nor skips
    // `secret_index`; all curve ops in the loop are `*_ct`.
    let mut seq_c: Vec<Scalar> = Vec::with_capacity(n);
    let mut seq_s1: Vec<Scalar> = Vec::with_capacity(n);
    let mut seq_s2: Vec<Scalar> = Vec::with_capacity(n);
    seq_c.push(ring_step_challenge(&msg_digest, l1_start, r1_start, l2_start));
    let mut cur_c = seq_c[0];
    let mut idx = wrap_inc_ct(secret_index, n);
    for _step in 1..n {
        let rs1 = random_scalar_from_urandom();
        let rs2 = random_scalar_from_urandom();
        seq_s1.push(rs1);
        seq_s2.push(rs2);
        let mut pk_i = AffinePoint::INFINITY;
        let mut d_i = AffinePoint::INFINITY;
        for j in 0..n {
            let sel = ct_eq_usize(j, idx);
            pk_i = ct_select_point(sel, decoded[j].0, pk_i);
            d_i = ct_select_point(sel, shifted_d[j], d_i);
        }
        let l1_i = point_add_ct(mul_g_ct(rs1), scalar_mul_ct(cur_c, pk_i));
        let r1_i = point_add_ct(scalar_mul_ct(rs1, u_scope), scalar_mul_ct(cur_c, key_image));
        let l2_i = point_add_ct(mul_g_ct(rs2), scalar_mul_ct(cur_c, d_i));
        cur_c = ring_step_challenge(&msg_digest, l1_i, r1_i, l2_i);
        seq_c.push(cur_c);
        idx = wrap_inc_ct(idx, n);
    }
    seq_s1.push(alpha1.sub(cur_c.mul(secret.note_sk)));
    seq_s2.push(alpha2.sub(cur_c.mul(x2)));
    let mut s1 = vec![Scalar::ZERO; n];
    let mut s2 = vec![Scalar::ZERO; n];
    let mut c = vec![Scalar::ZERO; n];
    // CT scatter: advance the ring target with division-free `wrap_inc_ct`
    // (never `% n`, a hardware `div`). All three sequential buffers share
    // that target: at t=n-1 it wraps to `secret_index`, where the final
    // challenge and both secret responses belong.
    for i in 0..n {
        let (mut ca, mut a1, mut a2) = (Scalar::ZERO, Scalar::ZERO, Scalar::ZERO);
        let mut target = wrap_inc_ct(secret_index, n);
        for t in 0..n {
            let sel = ct_eq_usize(i, target);
            ca = ct_select_scalar(sel, seq_c[t], ca);
            a1 = ct_select_scalar(sel, seq_s1[t], a1);
            a2 = ct_select_scalar(sel, seq_s2[t], a2);
            target = wrap_inc_ct(target, n);
        }
        c[i] = ca;
        s1[i] = a1;
        s2[i] = a2;
    }
    for s in seq_c.iter_mut().chain(seq_s1.iter_mut()).chain(seq_s2.iter_mut()) {
        zeroize_u64s(&mut s.0);
    }

    // Scrub ephemeral secrets immediately
    zeroize_u64s(&mut alpha1.0);
    zeroize_u64s(&mut alpha2.0);
    zeroize_u64s(&mut r_delta.0);
    zeroize_u64s(&mut x2.0);

    let mut scope = scope;
    scope.tier = scope.tier.canonical();

    Ok(ZkMscBadgeProof {
        scope,
        scoped_nullifier,
        delta_commitment,
        range_proof,
        c0: c[0].to_be_bytes(),
        s1: s1.into_iter().map(Scalar::to_be_bytes).collect(),
        s2: s2.into_iter().map(Scalar::to_be_bytes).collect(),
    })
}

/// Verify a zero-knowledge `MSC` ownership tier badge against `ring`, enforcing minimum tier
/// and exact `(network, scope_id, epoch)` binding.
pub fn verify_zk_msc_badge(
    ring: &[ShieldedMscNotePublic],
    proof: &ZkMscBadgeProof,
    expected_network: Network,
    expected_scope_id: &str,
    expected_epoch: u64,
    min_required_tier: MscTier,
) -> Result<(), String> {
    min_required_tier.validate()?;
    proof.scope.validate()?;
    if proof.scope.network != expected_network {
        return Err("ZK badge network mismatch".to_string());
    }
    if proof.scope.scope_id != expected_scope_id {
        return Err("ZK badge scope_id mismatch".to_string());
    }
    if proof.scope.epoch != expected_epoch {
        return Err("ZK badge epoch mismatch".to_string());
    }
    if proof.scope.tier < min_required_tier {
        return Err(format!(
            "ZK badge tier {} below required minimum {}",
            proof.scope.tier.label(),
            min_required_tier.label()
        ));
    }

    let decoded = validate_and_decode_ring(ring)?;
    let n = decoded.len();
    if proof.s1.len() != n || proof.s2.len() != n {
        return Err("ZK badge ring response length mismatch".to_string());
    }

    let key_image = AffinePoint::from_bytes(&proof.scoped_nullifier)
        .map_err(|e| format!("invalid scoped_nullifier point: {e}"))?;
    if key_image.infinity || !key_image.is_on_curve() {
        return Err("scoped_nullifier is infinity or off-curve".to_string());
    }
    let c_delta = AffinePoint::from_bytes(&proof.delta_commitment)
        .map_err(|e| format!("invalid delta_commitment point: {e}"))?;
    if c_delta.infinity || !c_delta.is_on_curve() {
        return Err("delta_commitment is infinity or off-curve".to_string());
    }

    let c0 = Scalar::from_be_bytes_exact(&proof.c0)
        .ok_or_else(|| "non-canonical c0 scalar".to_string())?;
    if c0.is_zero() {
        return Err("c0 scalar must be non-zero".to_string());
    }

    // 1. Verify 64-bit Bulletproofs range proof on C_delta wrt H_msc
    let h_msc = asset_generator(MSC_PROPERTY_ID);
    let r_digest = ring_digest(ring);
    let bp_ctx = range_context(&proof.scope, &r_digest, &proof.scoped_nullifier);
    if !verify_bulletproof_64_with_base(c_delta, h_msc, &proof.range_proof, &bp_ctx) {
        return Err("Bulletproofs 64-bit range proof verification failed".to_string());
    }

    // 2. Recompute shifted commitments D_i = C_i - (C_delta + tier_w * H_msc)
    let tier_w = proof.scope.tier.min_willets();
    let tier_term = scalar_mul_ct(Scalar::from_u64(tier_w), h_msc);
    let c_target = point_add_ct(c_delta, tier_term);
    let u_scope =
        scope_nullifier_generator(proof.scope.network, &proof.scope.scope_id, proof.scope.epoch)?;
    let u_scope_bytes = u_scope.to_bytes();
    let msg_digest = ring_transcript_digest(
        &proof.scope,
        &r_digest,
        &u_scope_bytes,
        &proof.scoped_nullifier,
        &proof.delta_commitment,
    );

    // 3. Verify dual-key AOS ring loop closes back to c0
    let mut cur_c = c0;
    for i in 0..n {
        let s1_i = Scalar::from_be_bytes_exact(&proof.s1[i])
            .ok_or_else(|| format!("non-canonical s1 scalar at index {i}"))?;
        let s2_i = Scalar::from_be_bytes_exact(&proof.s2[i])
            .ok_or_else(|| format!("non-canonical s2 scalar at index {i}"))?;

        let (pk_i, c_i) = decoded[i];
        let d_i = point_sub(c_i, c_target);

        let l1_i = point_add_ct(mul_g_ct(s1_i), scalar_mul_ct(cur_c, pk_i));
        let r1_i = point_add_ct(
            scalar_mul_ct(s1_i, u_scope),
            scalar_mul_ct(cur_c, key_image),
        );
        let l2_i = point_add_ct(mul_g_ct(s2_i), scalar_mul_ct(cur_c, d_i));
        cur_c = ring_step_challenge(&msg_digest, l1_i, r1_i, l2_i);
    }

    if cur_c != c0 {
        return Err("dual-key linkable ring signature verification failed".to_string());
    }
    Ok(())
}

const ZK_PROOF_WIRE_MAGIC: &[u8; 4] = b"MBZK";
const ZK_PROOF_WIRE_VERSION: u8 = 1;

fn encode_net_byte(net: Network) -> u8 {
    match net {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

fn decode_net_byte(b: u8) -> Result<Network, String> {
    match b {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Regtest),
        other => Err(format!("invalid network byte {other}")),
    }
}

/// Encode a public shielded `MSC` anonymity ring (`N * 66` bytes, bounded by `MAX_ZK_BADGE_RING_SIZE`).
pub fn encode_zk_ring_bytes(ring: &[ShieldedMscNotePublic]) -> Result<Vec<u8>, String> {
    if ring.len() < MIN_ZK_BADGE_RING_SIZE || ring.len() > MAX_ZK_BADGE_RING_SIZE {
        return Err(format!(
            "ring size must be in {MIN_ZK_BADGE_RING_SIZE}..={MAX_ZK_BADGE_RING_SIZE}, got {}",
            ring.len()
        ));
    }
    let mut out = Vec::with_capacity(2 + ring.len() * 66);
    out.extend_from_slice(&(ring.len() as u16).to_be_bytes());
    for n in ring {
        out.extend_from_slice(&n.note_pk);
        out.extend_from_slice(&n.value_commitment);
    }
    Ok(out)
}

/// Decode a public shielded `MSC` anonymity ring with strict size bounds and no trailing bytes.
pub fn decode_zk_ring_bytes(data: &[u8]) -> Result<Vec<ShieldedMscNotePublic>, String> {
    if data.len() < 2 {
        return Err("truncated ZK ring payload".to_string());
    }
    let count = u16::from_be_bytes([data[0], data[1]]) as usize;
    if count < MIN_ZK_BADGE_RING_SIZE || count > MAX_ZK_BADGE_RING_SIZE {
        return Err(format!(
            "ring size must be in {MIN_ZK_BADGE_RING_SIZE}..={MAX_ZK_BADGE_RING_SIZE}, got {count}"
        ));
    }
    let expected = 2 + count * 66;
    if data.len() != expected {
        return Err(format!(
            "ZK ring payload length mismatch: expected {expected}, got {}",
            data.len()
        ));
    }
    let mut ring = Vec::with_capacity(count);
    let mut pos = 2usize;
    for _ in 0..count {
        let mut note_pk = [0u8; 33];
        note_pk.copy_from_slice(&data[pos..pos + 33]);
        pos += 33;
        let mut value_commitment = [0u8; 33];
        value_commitment.copy_from_slice(&data[pos..pos + 33]);
        pos += 33;
        ring.push(ShieldedMscNotePublic {
            note_pk,
            value_commitment,
        });
    }
    Ok(ring)
}

impl ZkMscBadgeProof {
    /// Encode this ZK badge proof into a canonical length-prefixed binary representation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.scope.validate()?;
        if self.s1.len() != self.s2.len()
            || self.s1.len() < MIN_ZK_BADGE_RING_SIZE
            || self.s1.len() > MAX_ZK_BADGE_RING_SIZE
        {
            return Err("invalid ring response vector length".to_string());
        }
        let scope_b = self.scope.scope_id.as_bytes();
        let handle_b = self.scope.handle.as_bytes();
        let bp_bytes = self.range_proof.serialize();
        let n = self.s1.len();
        let mut out = Vec::with_capacity(
            4 + 1 + 1 + 2 + scope_b.len() + 8 + 8 + 2 + handle_b.len() + 32 + 33 + 33
                + bp_bytes.len()
                + 32
                + 2
                + n * 64,
        );
        out.extend_from_slice(ZK_PROOF_WIRE_MAGIC);
        out.push(ZK_PROOF_WIRE_VERSION);
        out.push(encode_net_byte(self.scope.network));
        out.extend_from_slice(&(scope_b.len() as u16).to_be_bytes());
        out.extend_from_slice(scope_b);
        out.extend_from_slice(&self.scope.epoch.to_be_bytes());
        out.extend_from_slice(&self.scope.tier.min_willets().to_be_bytes());
        out.extend_from_slice(&(handle_b.len() as u16).to_be_bytes());
        out.extend_from_slice(handle_b);
        out.extend_from_slice(&self.scope.posting_pubkey_xonly);
        out.extend_from_slice(&self.scoped_nullifier);
        out.extend_from_slice(&self.delta_commitment);
        out.extend_from_slice(&bp_bytes);
        out.extend_from_slice(&self.c0);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        for i in 0..n {
            out.extend_from_slice(&self.s1[i]);
            out.extend_from_slice(&self.s2[i]);
        }
        Ok(out)
    }

    /// Decode and structurally validate a [`ZkMscBadgeProof`] rejecting truncation or trailing bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
            let end = pos.checked_add(n).ok_or_else(|| "length overflow".to_string())?;
            if end > data.len() {
                return Err("truncated ZkMscBadgeProof wire payload".to_string());
            }
            let slice = &data[*pos..end];
            *pos = end;
            Ok(slice)
        };

        if take(&mut pos, 4)? != ZK_PROOF_WIRE_MAGIC {
            return Err("invalid ZkMscBadgeProof magic".to_string());
        }
        let ver = take(&mut pos, 1)?[0];
        if ver != ZK_PROOF_WIRE_VERSION {
            return Err(format!("unsupported ZkMscBadgeProof version {ver}"));
        }
        let network = decode_net_byte(take(&mut pos, 1)?[0])?;
        let scope_len = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let scope_id = std::str::from_utf8(take(&mut pos, scope_len)?)
            .map_err(|_| "invalid UTF-8 in scope_id".to_string())?
            .to_string();
        let epoch = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let tier_willets = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let tier = MscTier::from_min_willets(tier_willets)?;
        let handle_len = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let handle = std::str::from_utf8(take(&mut pos, handle_len)?)
            .map_err(|_| "invalid UTF-8 in handle".to_string())?
            .to_string();
        let mut posting_pubkey_xonly = [0u8; 32];
        posting_pubkey_xonly.copy_from_slice(take(&mut pos, 32)?);
        let mut scoped_nullifier = [0u8; 33];
        scoped_nullifier.copy_from_slice(take(&mut pos, 33)?);
        let mut delta_commitment = [0u8; 33];
        delta_commitment.copy_from_slice(take(&mut pos, 33)?);
        let range_proof = BulletproofRangeProof::deserialize(take(
            &mut pos,
            BulletproofRangeProof::BYTE_LEN,
        )?)?;
        let mut c0 = [0u8; 32];
        c0.copy_from_slice(take(&mut pos, 32)?);
        let n = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        if n < MIN_ZK_BADGE_RING_SIZE || n > MAX_ZK_BADGE_RING_SIZE {
            return Err(format!(
                "ZK proof ring size must be in {MIN_ZK_BADGE_RING_SIZE}..={MAX_ZK_BADGE_RING_SIZE}, got {n}"
            ));
        }
        let mut s1 = Vec::with_capacity(n);
        let mut s2 = Vec::with_capacity(n);
        for _ in 0..n {
            let mut a = [0u8; 32];
            a.copy_from_slice(take(&mut pos, 32)?);
            let mut b = [0u8; 32];
            b.copy_from_slice(take(&mut pos, 32)?);
            s1.push(a);
            s2.push(b);
        }
        if pos != data.len() {
            return Err("trailing bytes in ZkMscBadgeProof wire payload".to_string());
        }
        let scope = ZkBadgeScope {
            network,
            scope_id,
            epoch,
            tier,
            handle,
            posting_pubkey_xonly,
        };
        scope.validate()?;
        Ok(Self {
            scope,
            scoped_nullifier,
            delta_commitment,
            range_proof,
            c0,
            s1,
            s2,
        })
    }
}

#[cfg(test)]
mod priv_m8_tests {
    use super::*;
    use crate::tiers::MscTier;

    #[test]
    fn wrap_inc_ct_and_ct_eq_usize_edges() {
        for len in 1..=16usize {
            for idx in 0..len {
                let expected = if idx + 1 == len { 0 } else { idx + 1 };
                assert_eq!(wrap_inc_ct(idx, len), expected, "idx={idx} len={len}");
                for other in 0..len {
                    assert_eq!(ct_eq_usize(idx, other), u64::from(idx == other));
                }
            }
        }
    }

    fn scope() -> ZkBadgeScope {
        // x-only posting key: x-coordinate of 2*G (valid curve point).
        let pk = mul_g_ct(Scalar::from_u64(2)).to_bytes();
        let mut xonly = [0u8; 32];
        xonly.copy_from_slice(&pk[1..33]);
        ZkBadgeScope {
            network: Network::Mainnet,
            scope_id: "forum:priv-m8".to_string(),
            epoch: 7,
            tier: MscTier::Holder,
            handle: "m8_tester".to_string(),
            posting_pubkey_xonly: xonly,
        }
    }

    #[test]
    fn prove_verify_every_secret_index() {
        // [B-4] Every secret index (0, middle, n-1) must prove + verify
        // after the CT-gather rewrite; a wrong gather rotation breaks
        // all but one position. Holder tier is 1 MSC = 100_000_000.
        let n = 4usize;
        for secret_index in 0..n {
            let mut ring = Vec::with_capacity(n);
            let mut holder = None;
            for i in 0..n {
                let sec = ShieldedMscNoteSecret {
                    note_sk: random_scalar_from_urandom(),
                    value_willets: if i == secret_index {
                        250_000_000
                    } else {
                        50_000_000 * (i as u64 + 1)
                    },
                    blinding: random_scalar_from_urandom(),
                };
                ring.push(sec.to_public().expect("public"));
                if i == secret_index {
                    holder = Some(sec);
                }
            }
            let holder = holder.expect("holder");
            let proof = prove_zk_msc_badge(&ring, secret_index, &holder, scope())
                .unwrap_or_else(|e| panic!("prove at {secret_index}: {e}"));
            verify_zk_msc_badge(
                &ring,
                &proof,
                Network::Mainnet,
                "forum:priv-m8",
                7,
                MscTier::Holder,
            )
            .unwrap_or_else(|e| panic!("verify at {secret_index}: {e}"));
            // A mismatched secret/index pair must be refused.
            let other = wrap_inc_ct(secret_index, n);
            assert!(
                prove_zk_msc_badge(&ring, other, &holder, scope()).is_err(),
                "secret at wrong index {other} must fail"
            );
        }
    }

    #[test]
    fn priv_m8_witness_match_is_constant_time_source() {
        // B-2 regression: the witness-match loop in `prove_zk_msc_badge`
        // must compare BOTH 33-byte fields of every ring entry with
        // branchless `ct_eq_bytes` joined by bitwise `&`. Short-circuit
        // `==` lowers to variable-time `memcmp`, and `&&` makes the
        // `value_commitment` load/compare happen only at the secret
        // index (verified in release asm on the pinned head). This
        // source scan fails if either is reintroduced.
        let src = include_str!("zk_badge.rs");
        let start = src
            .find("Check secret matches public")
            .expect("witness-match loop marker");
        let end = src[start..]
            .find("selected_matches) != 1")
            .expect("witness-match loop end")
            + start;
        let region = &src[start..end];
        assert!(
            !region.contains("== entry.note_pk") && !region.contains("== entry.value_commitment"),
            "B-2: witness match must not use short-circuiting `==` (memcmp) on ring entries:\n{region}"
        );
        assert!(
            !region.contains("&&"),
            "B-2: witness match must not use short-circuiting `&&`:\n{region}"
        );
        assert!(
            region.matches("ct_eq_bytes").count() >= 2,
            "B-2: both note_pk and value_commitment must be compared with ct_eq_bytes:\n{region}"
        );
    }

    #[test]
    fn priv_m8_witness_match_rejects_commitment_mismatch_with_matching_pk() {
        // B-2 functional companion: a secret whose note_pk matches the
        // ring entry but whose value_commitment differs (different
        // blinding) must be refused by the witness pre-check. This is
        // the comparison the old `&&` skipped for every decoy entry.
        let holder = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: 250_000_000,
            blinding: random_scalar_from_urandom(),
        };
        let decoy = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: 50_000_000,
            blinding: random_scalar_from_urandom(),
        };
        let ring = vec![
            decoy.to_public().expect("decoy public"),
            holder.to_public().expect("holder public"),
        ];
        // Same note_sk (so note_pk matches ring[1]) but a different
        // blinding (so value_commitment differs).
        let impostor = ShieldedMscNoteSecret {
            note_sk: holder.note_sk,
            value_willets: holder.value_willets,
            blinding: random_scalar_from_urandom(),
        };
        let impostor_pub = impostor.to_public().expect("impostor public");
        assert_eq!(impostor_pub.note_pk, ring[1].note_pk);
        assert_ne!(impostor_pub.value_commitment, ring[1].value_commitment);
        let err = prove_zk_msc_badge(&ring, 1, &impostor, scope())
            .expect_err("commitment mismatch with matching note_pk must be refused");
        assert!(err.contains("does not match"), "{err}");
        // The genuine holder at the same index still proves + verifies.
        let proof = prove_zk_msc_badge(&ring, 1, &holder, scope()).expect("holder proves");
        verify_zk_msc_badge(
            &ring,
            &proof,
            Network::Mainnet,
            "forum:priv-m8",
            7,
            MscTier::Holder,
        )
        .expect("holder verifies");
    }
}

