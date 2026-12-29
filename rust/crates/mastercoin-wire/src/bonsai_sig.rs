//! Pure-`std` SHA-256 Bonsai-Profile Stateless Hypertree-Pruned Signatures (`MCQR v2` / `#1055`).
//!
//! Inspired by Zcash `ZIP 274` ("Bonsai", stateless SPHINCS+ tuned for wallets & hardware secure
//! elements) and adapted to Mastercoin Core's zero-dependency `SHA-256` / `HMAC-SHA256` boundary
//! (`std`-only, zero `crates.io` deps, zero elliptic-curve, RSA, or lattice assumptions):
//!
//! - **Exact wire sizes (`ZIP 274` layout):**
//!   - Public key: `40` bytes (`pk_seed[20] || root[20]`).
//!   - Signature: `7,812` bytes:
//!     - `20` B randomizer `R`
//!     - `3,960` B FORS (`k = 18` trees of height `a = 10`: `18 * (1 + 10) * 20` B)
//!     - `3,192` B WOTS+C across `d = 3` layers (`3 * (53 * 20 + 4)` B; checksum-free fixed digit
//!       sum `sigma = 232` over `53` base-8 chains)
//!     - `640` B Merkle authentication paths across `h = 8 + 8 + 16 = 32` levels (`32 * 20` B)
//! - **Stateless dual-profile hypertree pruning (identical verifier):**
//!   - [`BonsaiProfile::Regular`] (phones & hardware wallets): builds only the leftmost
//!     `2^{g_lambda}` leaves per layer (`g_0 = 7, g_1 = 7, g_2 = 9`) and grinds the message
//!     randomizer `R` so `9` fixed position bits are zero (`2^21` practical signature budget,
//!     `512` top-tree leaves → fast key setup & signing on MCU / hardware secure elements).
//!   - [`BonsaiProfile::HighVolume`] (exchanges, issuers, pools, servers): builds the full
//!     `h = [8, 8, 16]` hypertree (`2^32` positions, `2^28` signature budget, zero randomizer grind).
//!   - **Verifier invariance:** [`verify_bonsai_signature`] accepts both profiles identically with
//!     zero profile flag on the wire.
//! - **Cryptographic hygiene:**
//!   - Every key derivation binds `BONSAI_PARAM_HASH` (SHA-256 of the canonical parameter block
//!     including `"SHA-256"`, heights, WOTS+C target sum, and profile byte) so `Regular` and
//!     `HighVolume` keys derived from the same master seed never share `sk_seed`, `sk_prf`, or
//!     `pk_seed`.
//!   - Secret material is wrapped in [`ZeroizingSeed`] / explicit `zeroize_bytes` on `Drop`, and
//!     root equality uses constant-time comparison (`ct_eq_20`).
//!   - Includes [`bonsai_hqk_auth_digest`] for hardware-wallet `Hqk` split-proving (device signs
//!     only a compact PQ spend-authorization digest; untrusted host proves the outer STARK circuit).

use std::fmt;

use crate::error::WireError;
use crate::hash::{hmac_sha256, Sha256};
use crate::pq_hash::{zeroize_bytes, ZeroizingSeed};

/// Truncated SHA-256 node/seed length in bytes (160-bit internal hash values, matching ZIP 274).
pub const BONSAI_N: usize = 20;
/// Serialized public key length (`pk_seed[20] || root[20] = 40` bytes).
pub const BONSAI_PK_BYTES: usize = 2 * BONSAI_N;

/// Number of FORS trees per instance (`k = 18`).
pub const BONSAI_FORS_K: usize = 18;
/// Height of each FORS tree (`a = 10`, `2^10 = 1,024` leaves per tree).
pub const BONSAI_FORS_A: usize = 10;
/// Number of FORS digest bits (`k * a = 180` bits).
pub const BONSAI_FORS_BITS: usize = BONSAI_FORS_K * BONSAI_FORS_A;
/// Serialized FORS signature byte length (`18 * (1 + 10) * 20 = 3,960` bytes).
pub const BONSAI_FORS_SIG_BYTES: usize = BONSAI_FORS_K * (1 + BONSAI_FORS_A) * BONSAI_N;

/// Number of hypertree layers (`d = 3`; layer `0` is bottom, layer `2` is top).
pub const BONSAI_HT_LAYERS: usize = 3;
/// Full hypertree layer heights bottom-to-top (`h_0 = 8, h_1 = 8, h_2 = 16`, total `h = 32`).
pub const BONSAI_LAYER_HEIGHTS: [usize; BONSAI_HT_LAYERS] = [8, 8, 16];
/// Total hypertree height (`h = 32`).
pub const BONSAI_HT_TOTAL_HEIGHT: usize = 32;
/// Live heights for [`BonsaiProfile::Regular`] (`g_0 = 7, g_1 = 7, g_2 = 9`; `9` pruned bits).
pub const BONSAI_REGULAR_LIVE_HEIGHTS: [usize; BONSAI_HT_LAYERS] = [7, 7, 9];

/// WOTS+C base (`w = 8`, 3 bits per chain, digits `0..=7`).
pub const BONSAI_WOTS_W: usize = 8;
/// Number of WOTS+C chains per one-time key (`ell = 53`).
pub const BONSAI_WOTS_CHAINS: usize = 53;
/// Fixed required digit sum for checksum-free WOTS+C (`sigma = 232`).
pub const BONSAI_WOTS_TARGET_SUM: u32 = 232;
/// Serialized WOTS+C signature bytes per layer (`53 * 20 + 4 = 1,064` bytes).
pub const BONSAI_WOTS_LAYER_BYTES: usize = BONSAI_WOTS_CHAINS * BONSAI_N + 4;
/// Total Merkle authentication path bytes across all 3 layers (`32 * 20 = 640` bytes).
pub const BONSAI_AUTH_PATH_BYTES: usize = BONSAI_HT_TOTAL_HEIGHT * BONSAI_N;
/// Exact serialized signature byte length (`20 + 3,960 + 3 * 1,064 + 640 = 7,812` bytes).
pub const BONSAI_SIG_BYTES: usize = BONSAI_N
    + BONSAI_FORS_SIG_BYTES
    + BONSAI_HT_LAYERS * BONSAI_WOTS_LAYER_BYTES
    + BONSAI_AUTH_PATH_BYTES;

/// Maximum FIPS 205 / ZIP 274 context string length in bytes.
pub const BONSAI_MAX_CTX_LEN: usize = 255;

/// Upper bound on randomizer grind iterations for [`BonsaiProfile::Regular`] (expected `512`).
const MAX_PRUNE_GRIND_ITERS: u64 = 1 << 20;
/// Upper bound on WOTS+C counter grind iterations (expected `~2,040`).
const MAX_WOTS_C_COUNTER: u32 = 1 << 22;

// Domain tags (distinct ASCII labels; every hash is strictly domain-separated).
const DOMAIN_PARAM_BLOCK: &[u8] = b"Mastercoin:BonsaiSHA256:ParamBlock:v1";
const DOMAIN_KEYGEN: &[u8] = b"Mastercoin:BonsaiSHA256:KeyGen:v1";
const DOMAIN_PRF_MSG: &[u8] = b"Mastercoin:BonsaiSHA256:PrfMsg:v1";
const DOMAIN_H_MSG_INNER: &[u8] = b"Mastercoin:BonsaiSHA256:HMsgInner:v1";
const DOMAIN_H_MSG_DIGEST: &[u8] = b"Mastercoin:BonsaiSHA256:HMsgDigest:v1";
const DOMAIN_TWEAK: &[u8] = b"Mastercoin:BonsaiSHA256:Tweak:v1";
const DOMAIN_PRF_SK: &[u8] = b"Mastercoin:BonsaiSHA256:PrfSk:v1";
const DOMAIN_HQK_AUTH: &[u8] = b"Mastercoin:BonsaiSHA256:HqkAuth:v1";

// Compact 22-byte ADRS types.
const ADRS_WOTS_HASH: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE_NODE: u8 = 2;
const ADRS_FORS_TREE: u8 = 3;
const ADRS_FORS_ROOTS: u8 = 4;
const ADRS_WOTS_PRF: u8 = 5;
const ADRS_FORS_PRF: u8 = 6;
const ADRS_PRUNED_EMPTY: u8 = 7;
const ADRS_WOTS_C_DIGEST: u8 = 8;

/// Signer-side hypertree profile. Verifiers treat both profiles identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BonsaiProfile {
    /// Pruned hypertree (`g = [7, 7, 9]`, `9` zero-index bits; fast for hardware wallets/phones,
    /// `>= 2^21` signature budget).
    Regular = 0x00,
    /// Full unpruned hypertree (`g = [8, 8, 16]`, `0` pruned bits; high-volume servers/issuers,
    /// `>= 2^28` signature budget).
    HighVolume = 0x01,
}

impl BonsaiProfile {
    /// Live tree heights `(g_0, g_1, g_2)` built by this signer profile.
    pub const fn live_heights(self) -> [usize; BONSAI_HT_LAYERS] {
        match self {
            BonsaiProfile::Regular => BONSAI_REGULAR_LIVE_HEIGHTS,
            BonsaiProfile::HighVolume => BONSAI_LAYER_HEIGHTS,
        }
    }

    /// Canonical profile byte bound into key derivation so Regular and HighVolume keys from the
    /// same master seed never share `sk_seed`, `sk_prf`, or `pk_seed`.
    pub const fn mode_byte(self) -> u8 {
        self as u8
    }
}

/// 40-byte Bonsai-SHA256 public key (`pk_seed[20] || root[20]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BonsaiPublicKey {
    pub pk_seed: [u8; BONSAI_N],
    pub root: [u8; BONSAI_N],
}

impl BonsaiPublicKey {
    pub fn to_bytes(&self) -> [u8; BONSAI_PK_BYTES] {
        let mut out = [0u8; BONSAI_PK_BYTES];
        out[..BONSAI_N].copy_from_slice(&self.pk_seed);
        out[BONSAI_N..].copy_from_slice(&self.root);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != BONSAI_PK_BYTES {
            return Err(WireError::InvalidPayload(format!(
                "invalid Bonsai public key length: expected {BONSAI_PK_BYTES}, got {}",
                bytes.len()
            )));
        }
        let mut pk_seed = [0u8; BONSAI_N];
        let mut root = [0u8; BONSAI_N];
        pk_seed.copy_from_slice(&bytes[..BONSAI_N]);
        root.copy_from_slice(&bytes[BONSAI_N..]);
        Ok(Self { pk_seed, root })
    }
}

/// Stateless 7,812-byte Bonsai-SHA256 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct BonsaiSignature {
    pub randomizer: [u8; BONSAI_N],
    pub fors_leaves: [[u8; BONSAI_N]; BONSAI_FORS_K],
    pub fors_auth: [[[u8; BONSAI_N]; BONSAI_FORS_A]; BONSAI_FORS_K],
    pub ht_wots: [[[u8; BONSAI_N]; BONSAI_WOTS_CHAINS]; BONSAI_HT_LAYERS],
    pub ht_counters: [u32; BONSAI_HT_LAYERS],
    pub ht_auth: [Vec<[u8; BONSAI_N]>; BONSAI_HT_LAYERS],
}

impl fmt::Debug for BonsaiSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BonsaiSignature")
            .field("bytes", &BONSAI_SIG_BYTES)
            .field("ht_counters", &self.ht_counters)
            .finish()
    }
}

impl BonsaiSignature {
    /// Serialize to canonical 7,812-byte wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BONSAI_SIG_BYTES);
        out.extend_from_slice(&self.randomizer);
        for t in 0..BONSAI_FORS_K {
            out.extend_from_slice(&self.fors_leaves[t]);
            for j in 0..BONSAI_FORS_A {
                out.extend_from_slice(&self.fors_auth[t][j]);
            }
        }
        for layer in 0..BONSAI_HT_LAYERS {
            for c in 0..BONSAI_WOTS_CHAINS {
                out.extend_from_slice(&self.ht_wots[layer][c]);
            }
            out.extend_from_slice(&self.ht_counters[layer].to_be_bytes());
            debug_assert_eq!(self.ht_auth[layer].len(), BONSAI_LAYER_HEIGHTS[layer]);
            for node in &self.ht_auth[layer] {
                out.extend_from_slice(node);
            }
        }
        debug_assert_eq!(out.len(), BONSAI_SIG_BYTES);
        out
    }

    /// Deserialize from canonical 7,812-byte wire format (strict exact length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != BONSAI_SIG_BYTES {
            return Err(WireError::InvalidPayload(format!(
                "invalid Bonsai signature length: expected {BONSAI_SIG_BYTES}, got {}",
                bytes.len()
            )));
        }
        let mut pos = 0usize;
        let read_n = |pos: &mut usize| -> [u8; BONSAI_N] {
            let mut buf = [0u8; BONSAI_N];
            buf.copy_from_slice(&bytes[*pos..*pos + BONSAI_N]);
            *pos += BONSAI_N;
            buf
        };

        let randomizer = read_n(&mut pos);
        let mut fors_leaves = [[0u8; BONSAI_N]; BONSAI_FORS_K];
        let mut fors_auth = [[[0u8; BONSAI_N]; BONSAI_FORS_A]; BONSAI_FORS_K];
        for t in 0..BONSAI_FORS_K {
            fors_leaves[t] = read_n(&mut pos);
            for j in 0..BONSAI_FORS_A {
                fors_auth[t][j] = read_n(&mut pos);
            }
        }

        let mut ht_wots = [[[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS]; BONSAI_HT_LAYERS];
        let mut ht_counters = [0u32; BONSAI_HT_LAYERS];
        let mut ht_auth: [Vec<[u8; BONSAI_N]>; BONSAI_HT_LAYERS] = [Vec::new(), Vec::new(), Vec::new()];
        for layer in 0..BONSAI_HT_LAYERS {
            for c in 0..BONSAI_WOTS_CHAINS {
                ht_wots[layer][c] = read_n(&mut pos);
            }
            let ctr = u32::from_be_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
            ]);
            pos += 4;
            ht_counters[layer] = ctr;
            let h = BONSAI_LAYER_HEIGHTS[layer];
            let mut path = Vec::with_capacity(h);
            for _ in 0..h {
                path.push(read_n(&mut pos));
            }
            ht_auth[layer] = path;
        }
        debug_assert_eq!(pos, BONSAI_SIG_BYTES);
        Ok(Self {
            randomizer,
            fors_leaves,
            fors_auth,
            ht_wots,
            ht_counters,
            ht_auth,
        })
    }
}

/// Stateless Bonsai-SHA256 keypair. Keeps **zero signing state** and volatile-zeroizes all secret
/// seeds on [`Drop`]. Safe to restore from seed onto multiple phones or hardware wallets.
pub struct BonsaiKeypair {
    profile: BonsaiProfile,
    sk_seed: [u8; BONSAI_N],
    sk_prf: [u8; BONSAI_N],
    public_key: BonsaiPublicKey,
}

impl Drop for BonsaiKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
        zeroize_bytes(&mut self.sk_prf);
    }
}

impl fmt::Debug for BonsaiKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BonsaiKeypair")
            .field("profile", &self.profile)
            .field("public_key", &self.public_key)
            .field("sk_seed", &"[redacted]")
            .field("sk_prf", &"[redacted]")
            .finish()
    }
}

impl BonsaiKeypair {
    /// Deterministically derive a stateless Bonsai-SHA256 keypair from a 32-byte non-zero
    /// [`ZeroizingSeed`] and a signer [`BonsaiProfile`].
    ///
    /// Binds [`bonsai_param_hash`] and `profile.mode_byte()` into `sk_seed`, `sk_prf`, and
    /// `pk_seed`, guaranteeing cryptographic independence across parameter revisions and profiles.
    pub fn from_seed(master_seed: &ZeroizingSeed, profile: BonsaiProfile) -> Self {
        let param_hash = bonsai_param_hash(profile);
        let sk_seed = derive_seed_component(master_seed.as_bytes(), &param_hash, profile.mode_byte(), 0);
        let sk_prf = derive_seed_component(master_seed.as_bytes(), &param_hash, profile.mode_byte(), 1);
        let pk_seed = derive_seed_component(master_seed.as_bytes(), &param_hash, profile.mode_byte(), 2);

        let top_layer = (BONSAI_HT_LAYERS - 1) as u8;
        let top_full_h = BONSAI_LAYER_HEIGHTS[BONSAI_HT_LAYERS - 1];
        let top_live_h = profile.live_heights()[BONSAI_HT_LAYERS - 1];
        let (root, _) = build_xmss_tree_and_auth(
            &sk_seed,
            &pk_seed,
            top_layer,
            0,
            top_full_h,
            top_live_h,
            None,
        );

        Self {
            profile,
            sk_seed,
            sk_prf,
            public_key: BonsaiPublicKey { pk_seed, root },
        }
    }

    pub fn profile(&self) -> BonsaiProfile {
        self.profile
    }

    pub fn public_key(&self) -> BonsaiPublicKey {
        self.public_key
    }

    /// Deterministically sign `msg` under domain context `ctx` (`ctx.len() <= 255`), using optional
    /// caller-supplied 20-byte hedging entropy `opt_rand` (pass `&[0u8; 20]` for fully deterministic
    /// signing, or OS CSPRNG bytes for hedged signing).
    pub fn sign(
        &self,
        ctx: &[u8],
        msg: &[u8],
        opt_rand: &[u8; BONSAI_N],
    ) -> Result<BonsaiSignature, WireError> {
        if ctx.len() > BONSAI_MAX_CTX_LEN {
            return Err(WireError::InvalidPayload(format!(
                "Bonsai context exceeds {BONSAI_MAX_CTX_LEN} bytes (got {})",
                ctx.len()
            )));
        }

        let live_heights = self.profile.live_heights();

        // 1. Derive randomizer R, retrying if Regular profile requires pruned position bits = 0.
        let mut chosen_r = [0u8; BONSAI_N];
        let mut chosen_digest = ParsedDigest {
            fors_indices: [0u16; BONSAI_FORS_K],
            layer_leaves: [0u32; BONSAI_HT_LAYERS],
            layer_trees: [0u64; BONSAI_HT_LAYERS],
        };
        let mut found = false;

        for attempt in 0..MAX_PRUNE_GRIND_ITERS {
            let r = derive_randomizer(&self.sk_prf, &self.public_key, opt_rand, ctx, msg, attempt);
            let parsed = hash_message_and_parse(&r, &self.public_key, ctx, msg);
            if position_in_live_subset(&parsed.layer_leaves, &live_heights) {
                chosen_r = r;
                chosen_digest = parsed;
                found = true;
                break;
            }
        }
        if !found {
            return Err(WireError::InvalidPayload(
                "Bonsai hypertree pruning exceeded search budget".into(),
            ));
        }

        // 2. Sign FORS digest at the selected bottom-layer hypertree position.
        let bottom_tree = chosen_digest.layer_trees[0];
        let bottom_leaf = chosen_digest.layer_leaves[0];
        let (fors_pk, fors_leaves, fors_auth) = fors_sign(
            &self.sk_seed,
            &self.public_key.pk_seed,
            bottom_tree,
            bottom_leaf,
            &chosen_digest.fors_indices,
        );

        // 3. Sign up the 3-layer hypertree (bottom layer 0 -> middle layer 1 -> top layer 2).
        let mut current_root = fors_pk;
        let mut ht_wots = [[[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS]; BONSAI_HT_LAYERS];
        let mut ht_counters = [0u32; BONSAI_HT_LAYERS];
        let mut ht_auth: [Vec<[u8; BONSAI_N]>; BONSAI_HT_LAYERS] = [Vec::new(), Vec::new(), Vec::new()];

        for layer in 0..BONSAI_HT_LAYERS {
            let tree_id = chosen_digest.layer_trees[layer];
            let leaf_idx = chosen_digest.layer_leaves[layer];
            let (wots_sig, counter) = wots_c_sign(
                &self.sk_seed,
                &self.public_key.pk_seed,
                layer as u8,
                tree_id,
                leaf_idx,
                &current_root,
            )?;
            ht_wots[layer] = wots_sig;
            ht_counters[layer] = counter;

            let (tree_root, auth_opt) = build_xmss_tree_and_auth(
                &self.sk_seed,
                &self.public_key.pk_seed,
                layer as u8,
                tree_id,
                BONSAI_LAYER_HEIGHTS[layer],
                live_heights[layer],
                Some(leaf_idx),
            );
            ht_auth[layer] = auth_opt.expect("auth path requested for valid leaf_idx");
            current_root = tree_root;
        }

        debug_assert!(ct_eq_20(&current_root, &self.public_key.root));

        Ok(BonsaiSignature {
            randomizer: chosen_r,
            fors_leaves,
            fors_auth,
            ht_wots,
            ht_counters,
            ht_auth,
        })
    }
}

/// Verify a 7,812-byte Bonsai-SHA256 signature against `pk`, `ctx`, and `msg`.
///
/// Treats [`BonsaiProfile::Regular`] and [`BonsaiProfile::HighVolume`] signatures identically
/// with constant-time root comparison and strict context length enforcement.
pub fn verify_bonsai_signature(
    pk: &BonsaiPublicKey,
    ctx: &[u8],
    msg: &[u8],
    sig: &BonsaiSignature,
) -> bool {
    if ctx.len() > BONSAI_MAX_CTX_LEN {
        return false;
    }
    for layer in 0..BONSAI_HT_LAYERS {
        if sig.ht_auth[layer].len() != BONSAI_LAYER_HEIGHTS[layer] {
            return false;
        }
    }

    let parsed = hash_message_and_parse(&sig.randomizer, pk, ctx, msg);

    // 1. Reconstruct FORS public key from the 18 revealed leaves & authentication paths.
    let mut node = fors_pk_from_sig(
        &pk.pk_seed,
        parsed.layer_trees[0],
        parsed.layer_leaves[0],
        &parsed.fors_indices,
        &sig.fors_leaves,
        &sig.fors_auth,
    );

    // 2. Walk up all 3 hypertree layers via WOTS+C verification + Merkle path reconstruction.
    for layer in 0..BONSAI_HT_LAYERS {
        let tree_id = parsed.layer_trees[layer];
        let leaf_idx = parsed.layer_leaves[layer];
        let Some(wots_pk) = wots_c_pk_from_sig(
            &pk.pk_seed,
            layer as u8,
            tree_id,
            leaf_idx,
            &node,
            &sig.ht_wots[layer],
            sig.ht_counters[layer],
        ) else {
            return false;
        };

        node = merkle_root_from_auth(
            &pk.pk_seed,
            layer as u8,
            tree_id,
            leaf_idx,
            wots_pk,
            &sig.ht_auth[layer],
        );
    }

    ct_eq_20(&node, &pk.root)
}

/// Compute a domain-separated 32-byte hardware-wallet `Hqk` split-proving spend-authorization
/// digest binding a shielded note/anchor commitment and transaction sighash (`#1055`).
///
/// Under the split-proving pattern, a cold hardware device signs this compact 32-byte digest
/// using a [`BonsaiProfile::Regular`] key while the untrusted host proves the outer STARK circuit.
pub fn bonsai_hqk_auth_digest(
    domain_sep: &[u8],
    commitment: &[u8; 32],
    tx_sighash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_HQK_AUTH);
    h.update(&(domain_sep.len() as u32).to_be_bytes());
    h.update(domain_sep);
    h.update(commitment);
    h.update(tx_sighash);
    h.finalize()
}

/// Canonical 32-byte hash of the Bonsai-SHA256 parameter block for `profile` (ZIP 274 pattern:
/// binding hash name, sizes, target digit sum, and live heights prevents cross-profile key reuse).
pub fn bonsai_param_hash(profile: BonsaiProfile) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_PARAM_BLOCK);
    h.update(&(BONSAI_N as u32).to_be_bytes());
    h.update(&(BONSAI_FORS_K as u32).to_be_bytes());
    h.update(&(BONSAI_FORS_A as u32).to_be_bytes());
    h.update(&(BONSAI_HT_LAYERS as u32).to_be_bytes());
    for &height in &BONSAI_LAYER_HEIGHTS {
        h.update(&(height as u32).to_be_bytes());
    }
    for &live in &profile.live_heights() {
        h.update(&(live as u32).to_be_bytes());
    }
    h.update(&(BONSAI_WOTS_W as u32).to_be_bytes());
    h.update(&(BONSAI_WOTS_CHAINS as u32).to_be_bytes());
    h.update(&BONSAI_WOTS_TARGET_SUM.to_be_bytes());
    let hash_name = b"SHA-256";
    h.update(&(hash_name.len() as u32).to_be_bytes());
    h.update(hash_name);
    h.update(&[profile.mode_byte()]);
    h.finalize()
}

// ---------------------------------------------------------------------------
// Internal Cryptographic Helpers
// ---------------------------------------------------------------------------

#[inline(never)]
fn ct_eq_20(a: &[u8; BONSAI_N], b: &[u8; BONSAI_N]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..BONSAI_N {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[inline]
fn truncate20(digest: [u8; 32]) -> [u8; BONSAI_N] {
    let mut out = [0u8; BONSAI_N];
    out.copy_from_slice(&digest[..BONSAI_N]);
    out
}

fn derive_seed_component(
    master_seed: &[u8; 32],
    param_hash: &[u8; 32],
    mode_byte: u8,
    role: u8,
) -> [u8; BONSAI_N] {
    let mut payload = [0u8; 32 + 1 + 1 + 33];
    let dom = DOMAIN_KEYGEN;
    payload[..dom.len()].copy_from_slice(dom);
    payload[dom.len()..dom.len() + 32].copy_from_slice(param_hash);
    payload[dom.len() + 32] = mode_byte;
    payload[dom.len() + 33] = role;
    let mac = hmac_sha256(master_seed, &payload[..dom.len() + 34]);
    truncate20(mac)
}

#[derive(Clone, Copy)]
struct Adrs {
    bytes: [u8; 22],
}

impl Adrs {
    #[inline]
    fn new(layer: u8, tree: u64, adrs_type: u8, keypair: u32, word1: u32, word2: u32) -> Self {
        let mut bytes = [0u8; 22];
        bytes[0] = layer;
        bytes[1..9].copy_from_slice(&tree.to_be_bytes());
        bytes[9] = adrs_type;
        bytes[10..14].copy_from_slice(&keypair.to_be_bytes());
        bytes[14..18].copy_from_slice(&word1.to_be_bytes());
        bytes[18..22].copy_from_slice(&word2.to_be_bytes());
        Self { bytes }
    }
}

#[inline]
fn tweak_hash_one(pk_seed: &[u8; BONSAI_N], adrs: &Adrs, x: &[u8; BONSAI_N]) -> [u8; BONSAI_N] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TWEAK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    h.update(x);
    truncate20(h.finalize())
}

#[inline]
fn tweak_hash_two(
    pk_seed: &[u8; BONSAI_N],
    adrs: &Adrs,
    left: &[u8; BONSAI_N],
    right: &[u8; BONSAI_N],
) -> [u8; BONSAI_N] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TWEAK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    h.update(left);
    h.update(right);
    truncate20(h.finalize())
}

fn tweak_hash_slice(
    pk_seed: &[u8; BONSAI_N],
    adrs: &Adrs,
    items: &[[u8; BONSAI_N]],
) -> [u8; BONSAI_N] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TWEAK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    for item in items {
        h.update(item);
    }
    truncate20(h.finalize())
}

#[inline]
fn prf_sk(sk_seed: &[u8; BONSAI_N], pk_seed: &[u8; BONSAI_N], adrs: &Adrs) -> [u8; BONSAI_N] {
    let mut h = Sha256::new();
    h.update(DOMAIN_PRF_SK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    h.update(sk_seed);
    truncate20(h.finalize())
}

/// Deterministic empty-subtree digest for pruned right branches in [`BonsaiProfile::Regular`].
#[inline]
fn pruned_empty_node(pk_seed: &[u8; BONSAI_N], layer: u8, tree: u64, height: usize) -> [u8; BONSAI_N] {
    let adrs = Adrs::new(layer, tree, ADRS_PRUNED_EMPTY, 0, height as u32, 1);
    let mut h = Sha256::new();
    h.update(DOMAIN_TWEAK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    truncate20(h.finalize())
}

fn derive_randomizer(
    sk_prf: &[u8; BONSAI_N],
    pk: &BonsaiPublicKey,
    opt_rand: &[u8; BONSAI_N],
    ctx: &[u8],
    msg: &[u8],
    attempt: u64,
) -> [u8; BONSAI_N] {
    let mut msg_pre = Sha256::new();
    msg_pre.update(&[0x00u8, ctx.len() as u8]);
    msg_pre.update(ctx);
    msg_pre.update(msg);
    let msg_digest = msg_pre.finalize();

    let mut key = [0u8; 32];
    key[..BONSAI_N].copy_from_slice(sk_prf);
    let mut data = Vec::with_capacity(DOMAIN_PRF_MSG.len() + BONSAI_PK_BYTES + BONSAI_N + 32 + 8);
    data.extend_from_slice(DOMAIN_PRF_MSG);
    data.extend_from_slice(&pk.to_bytes());
    data.extend_from_slice(opt_rand);
    data.extend_from_slice(&msg_digest);
    data.extend_from_slice(&attempt.to_be_bytes());
    let mac = hmac_sha256(&key, &data);
    zeroize_bytes(&mut key);
    truncate20(mac)
}

struct ParsedDigest {
    fors_indices: [u16; BONSAI_FORS_K],
    layer_leaves: [u32; BONSAI_HT_LAYERS],
    layer_trees: [u64; BONSAI_HT_LAYERS],
}

fn hash_message_and_parse(
    r: &[u8; BONSAI_N],
    pk: &BonsaiPublicKey,
    ctx: &[u8],
    msg: &[u8],
) -> ParsedDigest {
    // Pure-mode message framing: 0x00 || len(ctx) || ctx || msg
    let mut inner = Sha256::new();
    inner.update(DOMAIN_H_MSG_INNER);
    inner.update(r);
    inner.update(&pk.to_bytes());
    inner.update(&[0x00u8, ctx.len() as u8]);
    inner.update(ctx);
    inner.update(msg);
    let inner_digest = inner.finalize();

    // Derive 32 bytes (256 bits) -> 180 bits FORS + 32 bits hypertree position (212 bits used).
    let mut dgs = Sha256::new();
    dgs.update(DOMAIN_H_MSG_DIGEST);
    dgs.update(r);
    dgs.update(&pk.pk_seed);
    dgs.update(&inner_digest);
    let digest = dgs.finalize();

    // Extract 18 x 10-bit FORS indices (big-endian bit stream).
    let mut fors_indices = [0u16; BONSAI_FORS_K];
    let mut bit_pos = 0usize;
    for slot in &mut fors_indices {
        let mut val: u16 = 0;
        for _ in 0..BONSAI_FORS_A {
            let byte = digest[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            val = (val << 1) | (bit as u16);
            bit_pos += 1;
        }
        *slot = val;
    }

    // Extract 32-bit global hypertree position (bits 180..212).
    let mut global_pos: u32 = 0;
    for _ in 0..BONSAI_HT_TOTAL_HEIGHT {
        let byte = digest[bit_pos / 8];
        let bit = (byte >> (7 - (bit_pos % 8))) & 1;
        global_pos = (global_pos << 1) | (bit as u32);
        bit_pos += 1;
    }

    // Split 32-bit global position into (layer_trees, layer_leaves) bottom-to-top:
    // layer 0: h_0 = 8  (leaf = bits 0..8,   tree = bits 8..32)
    // layer 1: h_1 = 8  (leaf = bits 8..16,  tree = bits 16..32)
    // layer 2: h_2 = 16 (leaf = bits 16..32, tree = 0)
    let mut layer_leaves = [0u32; BONSAI_HT_LAYERS];
    let mut layer_trees = [0u64; BONSAI_HT_LAYERS];
    let mut rem: u64 = global_pos as u64;
    for layer in 0..BONSAI_HT_LAYERS {
        let h = BONSAI_LAYER_HEIGHTS[layer];
        let mask = (1u64 << h) - 1;
        layer_leaves[layer] = (rem & mask) as u32;
        rem >>= h;
        layer_trees[layer] = rem;
    }

    ParsedDigest {
        fors_indices,
        layer_leaves,
        layer_trees,
    }
}

#[inline]
fn position_in_live_subset(
    layer_leaves: &[u32; BONSAI_HT_LAYERS],
    live_heights: &[usize; BONSAI_HT_LAYERS],
) -> bool {
    for layer in 0..BONSAI_HT_LAYERS {
        if (layer_leaves[layer] as u64) >= (1u64 << live_heights[layer]) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Checksum-Free WOTS+C (53 base-8 chains, fixed digit sum sigma = 232)
// ---------------------------------------------------------------------------

fn wots_c_digits(
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
    msg_root: &[u8; BONSAI_N],
    counter: u32,
) -> ([u8; BONSAI_WOTS_CHAINS], u32) {
    let adrs = Adrs::new(layer, tree, ADRS_WOTS_C_DIGEST, leaf_idx, counter, 0);
    let mut h = Sha256::new();
    h.update(DOMAIN_TWEAK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    h.update(msg_root);
    let digest = h.finalize();

    // Extract 53 x 3-bit base-8 digits (159 bits from the 256-bit digest).
    let mut digits = [0u8; BONSAI_WOTS_CHAINS];
    let mut sum: u32 = 0;
    let mut bit_pos = 0usize;
    for slot in &mut digits {
        let mut d: u8 = 0;
        for _ in 0..3 {
            let byte = digest[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            d = (d << 1) | bit;
            bit_pos += 1;
        }
        *slot = d;
        sum += d as u32;
    }
    (digits, sum)
}

fn wots_chain(
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
    chain_idx: usize,
    mut val: [u8; BONSAI_N],
    start: usize,
    steps: usize,
) -> [u8; BONSAI_N] {
    for step in start..start + steps {
        let adrs = Adrs::new(layer, tree, ADRS_WOTS_HASH, leaf_idx, chain_idx as u32, step as u32);
        val = tweak_hash_one(pk_seed, &adrs, &val);
    }
    val
}

fn wots_pk_gen(
    sk_seed: &[u8; BONSAI_N],
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
) -> [u8; BONSAI_N] {
    let mut tops = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
    for c in 0..BONSAI_WOTS_CHAINS {
        let prf_adrs = Adrs::new(layer, tree, ADRS_WOTS_PRF, leaf_idx, c as u32, 0);
        let sk_c = prf_sk(sk_seed, pk_seed, &prf_adrs);
        tops[c] = wots_chain(pk_seed, layer, tree, leaf_idx, c, sk_c, 0, BONSAI_WOTS_W - 1);
    }
    let pk_adrs = Adrs::new(layer, tree, ADRS_WOTS_PK, leaf_idx, 0, 0);
    tweak_hash_slice(pk_seed, &pk_adrs, &tops)
}

fn wots_c_sign(
    sk_seed: &[u8; BONSAI_N],
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
    msg_root: &[u8; BONSAI_N],
) -> Result<([[u8; BONSAI_N]; BONSAI_WOTS_CHAINS], u32), WireError> {
    let mut found_counter = None;
    let mut chosen_digits = [0u8; BONSAI_WOTS_CHAINS];
    for ctr in 0..MAX_WOTS_C_COUNTER {
        let (digits, sum) = wots_c_digits(pk_seed, layer, tree, leaf_idx, msg_root, ctr);
        if sum == BONSAI_WOTS_TARGET_SUM {
            found_counter = Some(ctr);
            chosen_digits = digits;
            break;
        }
    }
    let counter = found_counter.ok_or_else(|| {
        WireError::InvalidPayload("WOTS+C target digit sum search budget exceeded".into())
    })?;

    let mut sig = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
    for c in 0..BONSAI_WOTS_CHAINS {
        let prf_adrs = Adrs::new(layer, tree, ADRS_WOTS_PRF, leaf_idx, c as u32, 0);
        let sk_c = prf_sk(sk_seed, pk_seed, &prf_adrs);
        sig[c] = wots_chain(pk_seed, layer, tree, leaf_idx, c, sk_c, 0, chosen_digits[c] as usize);
    }
    Ok((sig, counter))
}

fn wots_c_pk_from_sig(
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
    msg_root: &[u8; BONSAI_N],
    sig: &[[u8; BONSAI_N]; BONSAI_WOTS_CHAINS],
    counter: u32,
) -> Option<[u8; BONSAI_N]> {
    let (digits, sum) = wots_c_digits(pk_seed, layer, tree, leaf_idx, msg_root, counter);
    if sum != BONSAI_WOTS_TARGET_SUM {
        return None;
    }
    let mut tops = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
    for c in 0..BONSAI_WOTS_CHAINS {
        let d = digits[c] as usize;
        tops[c] = wots_chain(
            pk_seed,
            layer,
            tree,
            leaf_idx,
            c,
            sig[c],
            d,
            (BONSAI_WOTS_W - 1) - d,
        );
    }
    let pk_adrs = Adrs::new(layer, tree, ADRS_WOTS_PK, leaf_idx, 0, 0);
    Some(tweak_hash_slice(pk_seed, &pk_adrs, &tops))
}

// ---------------------------------------------------------------------------
// FORS (k = 18 trees, height a = 10 -> 1,024 leaves per tree)
// ---------------------------------------------------------------------------

fn fors_sign(
    sk_seed: &[u8; BONSAI_N],
    pk_seed: &[u8; BONSAI_N],
    tree: u64,
    leaf_keypair: u32,
    indices: &[u16; BONSAI_FORS_K],
) -> (
    [u8; BONSAI_N],
    [[u8; BONSAI_N]; BONSAI_FORS_K],
    [[[u8; BONSAI_N]; BONSAI_FORS_A]; BONSAI_FORS_K],
) {
    let leaves_per_tree = 1usize << BONSAI_FORS_A;
    let mut roots = [[0u8; BONSAI_N]; BONSAI_FORS_K];
    let mut sig_leaves = [[0u8; BONSAI_N]; BONSAI_FORS_K];
    let mut sig_auth = [[[0u8; BONSAI_N]; BONSAI_FORS_A]; BONSAI_FORS_K];

    let mut level = vec![[0u8; BONSAI_N]; leaves_per_tree];

    for t in 0..BONSAI_FORS_K {
        let base_offset = t * leaves_per_tree;
        let target = indices[t] as usize;

        for i in 0..leaves_per_tree {
            let global_idx = (base_offset + i) as u32;
            let prf_adrs = Adrs::new(0, tree, ADRS_FORS_PRF, leaf_keypair, 0, global_idx);
            let sk_leaf = prf_sk(sk_seed, pk_seed, &prf_adrs);
            if i == target {
                sig_leaves[t] = sk_leaf;
            }
            let leaf_adrs = Adrs::new(0, tree, ADRS_FORS_TREE, leaf_keypair, 0, global_idx);
            level[i] = tweak_hash_one(pk_seed, &leaf_adrs, &sk_leaf);
        }

        let mut cur_len = leaves_per_tree;
        let mut cur_idx = target;
        let mut level_offset = base_offset;

        for height in 0..BONSAI_FORS_A {
            sig_auth[t][height] = level[cur_idx ^ 1];
            let next_len = cur_len / 2;
            level_offset /= 2;
            for i in 0..next_len {
                let node_adrs = Adrs::new(
                    0,
                    tree,
                    ADRS_FORS_TREE,
                    leaf_keypair,
                    (height + 1) as u32,
                    (level_offset + i) as u32,
                );
                level[i] = tweak_hash_two(pk_seed, &node_adrs, &level[2 * i], &level[2 * i + 1]);
            }
            cur_len = next_len;
            cur_idx /= 2;
        }
        roots[t] = level[0];
    }

    let pk_adrs = Adrs::new(0, tree, ADRS_FORS_ROOTS, leaf_keypair, 0, 0);
    let fors_pk = tweak_hash_slice(pk_seed, &pk_adrs, &roots);
    (fors_pk, sig_leaves, sig_auth)
}

fn fors_pk_from_sig(
    pk_seed: &[u8; BONSAI_N],
    tree: u64,
    leaf_keypair: u32,
    indices: &[u16; BONSAI_FORS_K],
    sig_leaves: &[[u8; BONSAI_N]; BONSAI_FORS_K],
    sig_auth: &[[[u8; BONSAI_N]; BONSAI_FORS_A]; BONSAI_FORS_K],
) -> [u8; BONSAI_N] {
    let leaves_per_tree = 1usize << BONSAI_FORS_A;
    let mut roots = [[0u8; BONSAI_N]; BONSAI_FORS_K];

    for t in 0..BONSAI_FORS_K {
        let mut idx = t * leaves_per_tree + (indices[t] as usize);
        let leaf_adrs = Adrs::new(0, tree, ADRS_FORS_TREE, leaf_keypair, 0, idx as u32);
        let mut node = tweak_hash_one(pk_seed, &leaf_adrs, &sig_leaves[t]);

        for height in 0..BONSAI_FORS_A {
            let parent_idx = idx / 2;
            let node_adrs = Adrs::new(
                0,
                tree,
                ADRS_FORS_TREE,
                leaf_keypair,
                (height + 1) as u32,
                parent_idx as u32,
            );
            node = if (idx & 1) == 0 {
                tweak_hash_two(pk_seed, &node_adrs, &node, &sig_auth[t][height])
            } else {
                tweak_hash_two(pk_seed, &node_adrs, &sig_auth[t][height], &node)
            };
            idx = parent_idx;
        }
        roots[t] = node;
    }

    let pk_adrs = Adrs::new(0, tree, ADRS_FORS_ROOTS, leaf_keypair, 0, 0);
    tweak_hash_slice(pk_seed, &pk_adrs, &roots)
}

// ---------------------------------------------------------------------------
// XMSS Hypertree Layer (supports Regular pruned live_h <= full_h seamlessly)
// ---------------------------------------------------------------------------

fn build_xmss_tree_and_auth(
    sk_seed: &[u8; BONSAI_N],
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    full_h: usize,
    live_h: usize,
    target_leaf: Option<u32>,
) -> ([u8; BONSAI_N], Option<Vec<[u8; BONSAI_N]>>) {
    debug_assert!(live_h <= full_h);
    let live_leaves = 1usize << live_h;
    let mut level = Vec::with_capacity(live_leaves);
    for i in 0..live_leaves {
        level.push(wots_pk_gen(sk_seed, pk_seed, layer, tree, i as u32));
    }

    let mut auth = target_leaf.map(|_| Vec::with_capacity(full_h));
    let mut cur_idx = target_leaf.unwrap_or(0) as usize;
    let mut cur_len = live_leaves;

    // 1. Reduce the live leftmost 2^{live_h} subtree to its root.
    for height in 0..live_h {
        if let Some(ref mut path) = auth {
            path.push(level[cur_idx ^ 1]);
        }
        let next_len = cur_len / 2;
        for i in 0..next_len {
            let adrs = Adrs::new(layer, tree, ADRS_TREE_NODE, 0, (height + 1) as u32, i as u32);
            level[i] = tweak_hash_two(pk_seed, &adrs, &level[2 * i], &level[2 * i + 1]);
        }
        cur_len = next_len;
        cur_idx /= 2;
    }

    // 2. For Regular pruned trees (live_h < full_h), lift the live subtree root up to full_h
    //    using deterministic domain-separated empty right siblings. The verifier walks these
    //    auth path entries identically to an unpruned HighVolume tree.
    let mut root = level[0];
    for height in live_h..full_h {
        let right_sibling = pruned_empty_node(pk_seed, layer, tree, height);
        if let Some(ref mut path) = auth {
            debug_assert_eq!(cur_idx, 0);
            path.push(right_sibling);
        }
        let adrs = Adrs::new(layer, tree, ADRS_TREE_NODE, 0, (height + 1) as u32, 0);
        root = tweak_hash_two(pk_seed, &adrs, &root, &right_sibling);
    }

    (root, auth)
}

fn merkle_root_from_auth(
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
    mut node: [u8; BONSAI_N],
    auth: &[[u8; BONSAI_N]],
) -> [u8; BONSAI_N] {
    let mut idx = leaf_idx as usize;
    for (height, sibling) in auth.iter().enumerate() {
        let parent_idx = idx / 2;
        let adrs = Adrs::new(
            layer,
            tree,
            ADRS_TREE_NODE,
            0,
            (height + 1) as u32,
            parent_idx as u32,
        );
        node = if (idx & 1) == 0 {
            tweak_hash_two(pk_seed, &adrs, &node, sibling)
        } else {
            tweak_hash_two(pk_seed, &adrs, sibling, &node)
        };
        idx = parent_idx;
    }
    node
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed(tag: u8) -> ZeroizingSeed {
        let mut raw = [tag; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = tag.wrapping_add((i as u8).wrapping_mul(17)).wrapping_add(1);
        }
        ZeroizingSeed::from_mut_array(&mut raw).expect("non-zero test seed")
    }

    #[test]
    fn exact_zip274_wire_sizes() {
        assert_eq!(BONSAI_PK_BYTES, 40);
        assert_eq!(BONSAI_FORS_SIG_BYTES, 3_960);
        assert_eq!(BONSAI_WOTS_LAYER_BYTES, 1_064);
        assert_eq!(BONSAI_AUTH_PATH_BYTES, 640);
        assert_eq!(BONSAI_SIG_BYTES, 7_812);
    }

    #[test]
    fn param_hash_separates_regular_and_high_volume_profiles() {
        let h_reg = bonsai_param_hash(BonsaiProfile::Regular);
        let h_hv = bonsai_param_hash(BonsaiProfile::HighVolume);
        assert_ne!(h_reg, h_hv);
        assert_eq!(h_reg, bonsai_param_hash(BonsaiProfile::Regular));

        // Same master seed produces distinct pk_seed / sk_seed across profiles (ZIP 274 safety).
        let seed = test_seed(0x42);
        let p_reg = derive_seed_component(seed.as_bytes(), &h_reg, BonsaiProfile::Regular.mode_byte(), 2);
        let p_hv = derive_seed_component(seed.as_bytes(), &h_hv, BonsaiProfile::HighVolume.mode_byte(), 2);
        assert_ne!(p_reg, p_hv);
    }

    #[test]
    fn regular_profile_sign_verify_and_serialization_roundtrip() {
        let seed = test_seed(0x11);
        let kp = BonsaiKeypair::from_seed(&seed, BonsaiProfile::Regular);
        let pk = kp.public_key();
        let pk_bytes = pk.to_bytes();
        assert_eq!(pk_bytes.len(), 40);
        assert_eq!(BonsaiPublicKey::from_bytes(&pk_bytes).unwrap(), pk);

        let ctx = b"Mastercoin:MCQR:v2";
        let msg = b"stateless post-quantum recovery claim for block 981797";
        let sig = kp.sign(ctx, msg, &[0u8; BONSAI_N]).expect("regular sign");
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), BONSAI_SIG_BYTES);

        let decoded = BonsaiSignature::from_bytes(&sig_bytes).expect("decode sig");
        assert_eq!(decoded, sig);
        assert!(verify_bonsai_signature(&pk, ctx, msg, &decoded));

        // Verify deterministic repeat with zero opt_rand matches byte-for-byte.
        let sig2 = kp.sign(ctx, msg, &[0u8; BONSAI_N]).expect("repeat sign");
        assert_eq!(sig.to_bytes(), sig2.to_bytes());

        // Verify hedged signing (non-zero opt_rand) produces a distinct valid signature.
        let sig_hedged = kp.sign(ctx, msg, &[0x5Au8; BONSAI_N]).expect("hedged sign");
        assert_ne!(sig.randomizer, sig_hedged.randomizer);
        assert!(verify_bonsai_signature(&pk, ctx, msg, &sig_hedged));
    }

    #[test]
    fn adversarial_tamper_rejection() {
        let seed = test_seed(0x22);
        let kp = BonsaiKeypair::from_seed(&seed, BonsaiProfile::Regular);
        let pk = kp.public_key();
        let ctx = b"Mastercoin:MCPR1:v2";
        let msg = b"proof-of-reserve root 0xdeadbeef";
        let sig = kp.sign(ctx, msg, &[0x07u8; BONSAI_N]).expect("sign");

        // 1. Tampered message rejected.
        assert!(!verify_bonsai_signature(&pk, ctx, b"proof-of-reserve root 0xdeadbeee", &sig));
        // 2. Tampered context rejected.
        assert!(!verify_bonsai_signature(&pk, b"Mastercoin:MCPR1:v1", msg, &sig));
        // 3. Oversized context rejected on both sign and verify.
        let long_ctx = [b'A'; BONSAI_MAX_CTX_LEN + 1];
        assert!(kp.sign(&long_ctx, msg, &[0u8; BONSAI_N]).is_err());
        assert!(!verify_bonsai_signature(&pk, &long_ctx, msg, &sig));
        // 4. Tampered randomizer rejected.
        let mut bad_r = sig.clone();
        bad_r.randomizer[0] ^= 0x01;
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &bad_r));
        // 5. Tampered FORS leaf rejected.
        let mut bad_fors = sig.clone();
        bad_fors.fors_leaves[0][0] ^= 0x80;
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &bad_fors));
        // 6. Tampered WOTS+C chain rejected.
        let mut bad_wots = sig.clone();
        bad_wots.ht_wots[1][10][3] ^= 0x04;
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &bad_wots));
        // 7. Tampered WOTS+C counter (breaks fixed digit sum sigma = 232) rejected.
        let mut bad_ctr = sig.clone();
        bad_ctr.ht_counters[0] = bad_ctr.ht_counters[0].wrapping_add(1);
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &bad_ctr));
        // 8. Tampered Merkle auth path rejected.
        let mut bad_auth = sig.clone();
        bad_auth.ht_auth[2][15][19] ^= 0x01;
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &bad_auth));
        // 9. Wrong public key rejected.
        let other_kp = BonsaiKeypair::from_seed(&test_seed(0x99), BonsaiProfile::Regular);
        assert!(!verify_bonsai_signature(&other_kp.public_key(), ctx, msg, &sig));
        // 10. Truncated/oversized wire encodings rejected.
        let raw = sig.to_bytes();
        assert!(BonsaiSignature::from_bytes(&raw[..BONSAI_SIG_BYTES - 1]).is_err());
        let mut oversized = raw.clone();
        oversized.push(0);
        assert!(BonsaiSignature::from_bytes(&oversized).is_err());
        assert!(BonsaiPublicKey::from_bytes(&[0u8; 39]).is_err());
        assert!(BonsaiPublicKey::from_bytes(&[0u8; 41]).is_err());
    }

    #[test]
    fn hqk_hardware_wallet_split_proving_flow() {
        // Hardware wallet holds Regular-profile Bonsai seed; untrusted host verifies Hqk leaf.
        let hw_seed = test_seed(0x77);
        let hw_kp = BonsaiKeypair::from_seed(&hw_seed, BonsaiProfile::Regular);
        let hw_pk = hw_kp.public_key();

        let note_commit = [0xAAu8; 32];
        let tx_sighash = [0xBBu8; 32];
        let hqk_digest = bonsai_hqk_auth_digest(b"Mastercoin:ShieldedSpend:v2", &note_commit, &tx_sighash);

        let ctx = b"Mastercoin:HqkDeviceLeaf:v1";
        let sig = hw_kp.sign(ctx, &hqk_digest, &[0x13u8; BONSAI_N]).expect("hw sign");
        assert!(verify_bonsai_signature(&hw_pk, ctx, &hqk_digest, &sig));

        // Modifying tx_sighash invalidates the hardware spend-auth proof.
        let alt_digest = bonsai_hqk_auth_digest(b"Mastercoin:ShieldedSpend:v2", &note_commit, &[0xBCu8; 32]);
        assert!(!verify_bonsai_signature(&hw_pk, ctx, &alt_digest, &sig));
    }

    #[test]
    fn unpruned_high_volume_subtree_verified_by_same_verifier() {
        // Verify that an unpruned position with leaf indices OUTSIDE the Regular pruned range
        // (e.g., layer 0 leaf >= 128, layer 1 leaf >= 128) verifies through the EXACT same
        // merkle_root_from_auth + wots_c_pk_from_sig path used by verify_bonsai_signature.
        let sk_seed = [0x33u8; BONSAI_N];
        let pk_seed = [0x44u8; BONSAI_N];
        let msg_root = [0x55u8; BONSAI_N];
        let leaf_idx: u32 = 200; // >= 2^7 (128), outside Regular live subset!
        let tree_id: u64 = 7;

        let (wots_sig, ctr) = wots_c_sign(&sk_seed, &pk_seed, 0, tree_id, leaf_idx, &msg_root)
            .expect("wots_c_sign");
        let (root, auth) = build_xmss_tree_and_auth(
            &sk_seed,
            &pk_seed,
            0,
            tree_id,
            BONSAI_LAYER_HEIGHTS[0],
            BONSAI_LAYER_HEIGHTS[0], // full unpruned height 8 (256 leaves)
            Some(leaf_idx),
        );
        let auth = auth.unwrap();
        assert_eq!(auth.len(), 8);

        let recovered_pk = wots_c_pk_from_sig(&pk_seed, 0, tree_id, leaf_idx, &msg_root, &wots_sig, ctr)
            .expect("valid WOTS+C digit sum");
        let recovered_root = merkle_root_from_auth(&pk_seed, 0, tree_id, leaf_idx, recovered_pk, &auth);
        assert!(ct_eq_20(&root, &recovered_root));
    }
}
