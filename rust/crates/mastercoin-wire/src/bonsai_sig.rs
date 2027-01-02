//! Pure-`std` SHA-256 Bonsai-Profile Stateless Hypertree-Pruned Signatures (`MCQR v2` / `#1055`).
//!
//! Inspired by Zcash `ZIP 274` ("Bonsai", stateless SPHINCS+ tuned for wallets & hardware secure
//! elements) and adapted to Mastercoin Core's zero-dependency `SHA-256` / `HMAC-SHA256` boundary
//! (`std`-only, zero `crates.io` deps, zero elliptic-curve, RSA, or lattice assumptions):
//!
//! - **Exact wire sizes (`ZIP 274` §Encoding / `ZPQ-SHA2-160` §7 layout):**
//!   - Public key: `40` bytes (`pk_seed[20] || root[20]`).
//!   - Signature: `7,812` bytes:
//!     - `20` B randomizer `R`
//!     - `3,960` B FORS (`k = 18` trees of height `a = 10`: `18 * (1 + 10) * 20` B)
//!     - `3,192` B WOTS+C across `d = 3` layers (`3 * (4 + 53 * 20)` B: 4-byte big-endian counter
//!       followed by `53` base-8 chains; leading digit-hash bit `0` + fixed digit sum `sigma = 232`
//!       over bits `[1, 160)` per `ZIP 274` §"Digit hash" / `ZPQ-SHA2-160` §3)
//!     - `640` B Merkle authentication paths across `h = 8 + 8 + 16 = 32` levels (`32 * 20` B)
//!   - Multi-node public-key compressions (`18` FORS roots and `53` WOTS+C chain ends) use
//!     `T(A, X) = first20(SHA-512(pk_seed || zeros(108) || A || X))` (`ZPQ-SHA2-160` §3 /
//!     `ZIP 274` §"Hash functions") so multi-block intermediate states carry 512-bit chaining
//!     security (`>= 160`-bit DM-SPR).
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
use crate::wallet_import::sha512;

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
/// Required leading zero bits in the 160-bit WOTS+C digit hash `G` (`ZIP 274` §"Digit hash",
/// `ZPQ-SHA2-160` §2 & §3: bit `0` must be `0`, digits occupy bits `[1, 160)`).
const BONSAI_WOTS_LEADING_ZERO_BITS: usize = 1;
/// Number of WOTS+C chains per one-time key (`ell = (160 - 1) / 3 = 53`).
pub const BONSAI_WOTS_CHAINS: usize = 53;
/// Fixed required digit sum for checksum-free WOTS+C (`sigma = 232`).
pub const BONSAI_WOTS_TARGET_SUM: u32 = 232;
/// Serialized WOTS+C signature bytes per layer (`4 + 53 * 20 = 1,064` bytes: counter then chains).
pub const BONSAI_WOTS_LAYER_BYTES: usize = 4 + BONSAI_WOTS_CHAINS * BONSAI_N;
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
/// Upper bound on WOTS+C counter grind iterations (expected `~4,141` with leading zero bit + `sigma = 232`).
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
    /// Serialize to canonical 7,812-byte wire format (`ZIP 274` §"Specification — Encoding" /
    /// `ZPQ-SHA2-160` §7 "Signature layout"):
    /// - `0..20`: 20-byte randomizer `R`
    /// - `20..3980`: 18 FORS proofs of 220 bytes (`secret[20] || siblings[10 * 20]`)
    /// - For each hypertree layer `0..3`:
    ///   - 4-byte big-endian counter `I2BEOSP_32(c)` (`3980..3984`, `5204..5208`, `6428..6432`)
    ///   - 53 WOTS+C 20-byte chain values (`3984..5044`, `5208..6268`, `6432..7492`)
    ///   - `h_layer` 20-byte Merkle sibling nodes (`5044..5204`, `6268..6428`, `7492..7812`)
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
            out.extend_from_slice(&self.ht_counters[layer].to_be_bytes());
            for c in 0..BONSAI_WOTS_CHAINS {
                out.extend_from_slice(&self.ht_wots[layer][c]);
            }
            debug_assert_eq!(self.ht_auth[layer].len(), BONSAI_LAYER_HEIGHTS[layer]);
            for node in &self.ht_auth[layer] {
                out.extend_from_slice(node);
            }
        }
        debug_assert_eq!(out.len(), BONSAI_SIG_BYTES);
        out
    }

    /// Deserialize from canonical 7,812-byte wire format (`ZIP 274` §"Specification — Encoding" /
    /// `ZPQ-SHA2-160` §7 "Signature layout": counter-then-chains per layer, strict exact length).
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
            let ctr = u32::from_be_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
            ]);
            pos += 4;
            ht_counters[layer] = ctr;
            for c in 0..BONSAI_WOTS_CHAINS {
                ht_wots[layer][c] = read_n(&mut pos);
            }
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
    h.update(&(BONSAI_WOTS_LEADING_ZERO_BITS as u32).to_be_bytes());
    let hash_name = b"SHA-256/SHA-512";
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

/// Multi-node public-key compression `T(A, X)` for 18 FORS tree roots (`ADRS_FORS_ROOTS = 4`,
/// 510-byte input) and 53 WOTS+C chain ends (`ADRS_WOTS_PK = 1`, 1,210-byte input).
///
/// Normative spec citation: `ZPQ-SHA2-160` §3 ("Hashes and addresses") and `ZIP 274`
/// §"Specification — Hash functions" / §"Rationale — Security analysis (Internal state / DM-SPR)":
/// `T(A, X) = first20(SHA-512(S || zeros(108) || A || X))`.
///
/// Because `X` hashes 3 or more 20-byte nodes across multiple compression blocks, a 256-bit
/// chaining state (SHA-256) caps multi-block intermediate-state collision resistance (DM-SPR)
/// at `~2^128`, below Bonsai's 160-bit target. Padding the 20-byte public seed `S` (`pk_seed`)
/// with 108 zero bytes fills the entire first 128-byte SHA-512 block so no variable address or
/// node byte enters block 0, while SHA-512's 512-bit chaining state provides `>= 160`-bit DM-SPR.
fn tweak_hash_slice(
    pk_seed: &[u8; BONSAI_N],
    adrs: &Adrs,
    items: &[[u8; BONSAI_N]],
) -> [u8; BONSAI_N] {
    const SHA512_BLOCK_BYTES: usize = 128;
    const ADRS_BYTES: usize = 22;
    const MAX_STACK_ITEMS: usize = BONSAI_WOTS_CHAINS;
    const MAX_STACK_LEN: usize = SHA512_BLOCK_BYTES + ADRS_BYTES + MAX_STACK_ITEMS * BONSAI_N;

    let total_len = SHA512_BLOCK_BYTES + ADRS_BYTES + items.len() * BONSAI_N;
    let digest = if items.len() <= MAX_STACK_ITEMS {
        let mut buf = [0u8; MAX_STACK_LEN];
        buf[..BONSAI_N].copy_from_slice(pk_seed);
        // `buf[BONSAI_N..SHA512_BLOCK_BYTES]` holds the required 108 zero padding bytes.
        buf[SHA512_BLOCK_BYTES..SHA512_BLOCK_BYTES + ADRS_BYTES].copy_from_slice(&adrs.bytes);
        let mut off = SHA512_BLOCK_BYTES + ADRS_BYTES;
        for item in items {
            buf[off..off + BONSAI_N].copy_from_slice(item);
            off += BONSAI_N;
        }
        debug_assert_eq!(off, total_len);
        sha512(&buf[..total_len])
    } else {
        let mut buf = vec![0u8; total_len];
        buf[..BONSAI_N].copy_from_slice(pk_seed);
        buf[SHA512_BLOCK_BYTES..SHA512_BLOCK_BYTES + ADRS_BYTES].copy_from_slice(&adrs.bytes);
        let mut off = SHA512_BLOCK_BYTES + ADRS_BYTES;
        for item in items {
            buf[off..off + BONSAI_N].copy_from_slice(item);
            off += BONSAI_N;
        }
        sha512(&buf)
    };
    let mut out = [0u8; BONSAI_N];
    out.copy_from_slice(&digest[..BONSAI_N]);
    out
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
// Checksum-Free WOTS+C (53 base-8 chains, leading zero bit + fixed digit sum sigma = 232)
// ---------------------------------------------------------------------------

/// Parse a 20-byte (160-bit) WOTS+C digit hash `G` per `ZIP 274` §"Specification — Hash functions —
/// Digit hash" & §"Verification" (step 4) and `ZPQ-SHA2-160` §3 ("Digits") & §6 (step 4):
/// - Bit `0` (most significant bit of `g[0]`) MUST be zero (`leading_bit_zero`).
/// - Bits `[1, 160)` are read MSB-first as `53` three-bit unsigned digits `m_0..m_52`, with
///   `m_i` occupying bits `[1 + 3*i, 4 + 3*i)`, binding all `160` bits of `G`.
#[inline]
fn parse_wots_c_digit_hash(g: &[u8; BONSAI_N]) -> (bool, [u8; BONSAI_WOTS_CHAINS], u32) {
    let leading_bit_zero = (g[0] & 0x80) == 0;
    let mut digits = [0u8; BONSAI_WOTS_CHAINS];
    let mut sum: u32 = 0;
    let mut bit_pos = BONSAI_WOTS_LEADING_ZERO_BITS;
    for slot in &mut digits {
        let mut d: u8 = 0;
        for _ in 0..3 {
            let byte = g[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            d = (d << 1) | bit;
            bit_pos += 1;
        }
        *slot = d;
        sum += d as u32;
    }
    debug_assert_eq!(bit_pos, BONSAI_N * 8);
    (leading_bit_zero, digits, sum)
}

fn wots_c_digits(
    pk_seed: &[u8; BONSAI_N],
    layer: u8,
    tree: u64,
    leaf_idx: u32,
    msg_root: &[u8; BONSAI_N],
    counter: u32,
) -> (bool, [u8; BONSAI_WOTS_CHAINS], u32) {
    let adrs = Adrs::new(layer, tree, ADRS_WOTS_C_DIGEST, leaf_idx, counter, 0);
    let mut h = Sha256::new();
    h.update(DOMAIN_TWEAK);
    h.update(pk_seed);
    h.update(&adrs.bytes);
    h.update(msg_root);
    let g = truncate20(h.finalize());
    parse_wots_c_digit_hash(&g)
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
    // ZIP 274 §"Specification — Signing" (step 3) / ZPQ-SHA2-160 §5 (step 3):
    // search upward from 0 and select the smallest counter whose 160-bit digit hash G has
    // bit 0 == 0 and bits [1, 160) summing to sigma = 232.
    let mut found_counter = None;
    let mut chosen_digits = [0u8; BONSAI_WOTS_CHAINS];
    for ctr in 0..MAX_WOTS_C_COUNTER {
        let (leading_bit_zero, digits, sum) =
            wots_c_digits(pk_seed, layer, tree, leaf_idx, msg_root, ctr);
        if leading_bit_zero && sum == BONSAI_WOTS_TARGET_SUM {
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
    // ZIP 274 §"Specification — Verification" (step 4) / ZPQ-SHA2-160 §6 (step 4):
    // reject unless the leading bit of G is zero AND the 53 digits in bits [1, 160) sum to 232.
    let (leading_bit_zero, digits, sum) =
        wots_c_digits(pk_seed, layer, tree, leaf_idx, msg_root, counter);
    if !leading_bit_zero || sum != BONSAI_WOTS_TARGET_SUM {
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

    fn hex20(s: &str) -> [u8; BONSAI_N] {
        let bytes = crate::hex::decode(s).expect("valid hex");
        assert_eq!(bytes.len(), BONSAI_N);
        let mut out = [0u8; BONSAI_N];
        out.copy_from_slice(&bytes);
        out
    }

    /// Official `ZPQ-SHA2-160` (`v0.2.0` `vectors/kat.json`, case `fixture-key-message-130`)
    /// 18 FORS tree roots and 53 layer-0 WOTS+C chain endpoints at `hypertree_index = 2957624`
    /// (`tree = 11553`, `leaf = 56`), verifying `T(A, X) = first20(SHA-512(S || zeros(108) || A || X))`
    /// (`ZPQ-SHA2-160` §3 / `ZIP 274` §"Hash functions").
    fn zpq_sha2_160_fixture_130_nodes() -> (
        [u8; BONSAI_N],
        u64,
        u32,
        [[u8; BONSAI_N]; BONSAI_FORS_K],
        [u8; BONSAI_N],
        [[u8; BONSAI_N]; BONSAI_WOTS_CHAINS],
        [u8; BONSAI_N],
    ) {
        let pk_seed = hex20("c7dafd90b356690c2fc2e5f89bbe5174172acde0");
        let tree0: u64 = 11_553;
        let leaf0: u32 = 56;
        let fors_root_hex: [&str; BONSAI_FORS_K] = [
            "7601cece3b26af62a006ba79bf09d8078c1506c4", "5451fbd7c0af8d16e6cf1129c727a3890f6273ce",
            "12262cc1d3f7440d33d2e202f98c20e8529af1a8", "37a28757f2cf6232038a4a46f9de1e039359ed4f",
            "9246bbf8d00b2a134504985afca2d1a04e6b0aad", "95308d096c649263c213a3d576bcfa2428ea1c8c",
            "1e9ee6238c11c2d5ce99c1619e10c92cb64f8393", "9da3fe36e8cf12699310c01130a2da6294b34bf8",
            "6458ae7af551d37d1d77a8bf9c453f9a61c8589d", "7bf96cfae167e7459253f6db6ae5ed496d56d533",
            "d4769fee77140aff2bbef37e7b319cb6d5715241", "da3317412f66ae15375c0512dbc8cab2dc5c462e",
            "26c0b0fc2344afca3ef54d47204480d10019bc8c", "e924193513789082cca2e922afb1749458b1577f",
            "bdfadffb5d4544db4387c9f775bc15fb9301c7fe", "14e0b513a1818c9f6df5153b1a9ac81324d31a89",
            "7056526a855e0336ad19acaef19b985138fbd72e", "1c44013333d9ab1bc455c2feff5c001e839dae3d",
        ];
        let mut fors_roots = [[0u8; BONSAI_N]; BONSAI_FORS_K];
        for (i, s) in fors_root_hex.iter().enumerate() {
            fors_roots[i] = hex20(s);
        }
        let expected_fors_pk = hex20("b980707b74480c55b5af42d42a752e08ea161fcd");

        let wots_end_hex: [&str; BONSAI_WOTS_CHAINS] = [
            "681d978c70258de9bf5855558c8996918cc121e2", "3be2a772a8cf13f2d3b686148d99138c0c38b9bf",
            "551dcbe008b676c695f677e1ade444c1a61dcc3f", "73da6573556b8bcd29887db44068ab46fe681929",
            "ceb01a2d32f4d6e85a04b5deb1f47896f1e7dd41", "8dbafa300c5a1e12d91be080bf539efcf00084ae",
            "cda16363ef83bf013bfb421b9a654ce27f486fdf", "cd3fe6f00884f22fee906b33f4b75a5723545e40",
            "3d6edb8cef19a9965e6e1fe03624d9fd34b74943", "66f941d5658c03c05e04ac25bffab5662e5cd6d9",
            "6f78d2055213b2c2af53edfb04c59772414fe9a3", "fc8212884f2f2a698d6e0e02607534cf983d6ae9",
            "c5e044da1bf0e0fd71745d379f36ee2d92c0122b", "9c5bbdeefd0c63c6eb4cdad342ea847e78e93ba4",
            "25877691b18be8d5be1668f3a88eea01a4918bdb", "b4b37d392991089905be3ba899b4a6469c1e98b3",
            "8b13e9c071913f81ccbb47be6babed599574e374", "6538ea47283ac84a82d05f808b4dbdc2100c47e3",
            "329ae7beb82849b0647e71c8aedbbd871dca311c", "d271047e499f2f62b2c3cc08e8309beac4392108",
            "234455d4b93c8f157eecb3c44bbf7ecea168ea06", "739e77f99c4a5646eb1358a5a787c16ea51cf1c9",
            "3fccf47105ca363d8af3c0cb362a20a31333fc6e", "9642ba2af11915ae8b532e77d97529bdc0147299",
            "8c013a3aa492e8fbc1bc9a92cd24f3a72aedf784", "e8d607719705e577a4b91d2609157085b2c7e20e",
            "627776bf472ca0262a00bc72059e4c8553da3671", "79dfee39766e5a84213331b1ae21bb28a69c3fdf",
            "7777254cb92321e30e3da28a4f1667ebaebbf515", "7aff12adaff3dfb734a5a90e818a62481547ac1e",
            "8cd0cece2dbff7d4102020dcac7947512136ff90", "428cdfeb75a3b210360c0baafe836e65891fd7e0",
            "5f9f2273f25f08a6f7f70b2d730f4077f4d7d72d", "3e3b52b2c14e56367cad47e985a3ed3d00c1fddd",
            "9fa8ec740d1a04605e42ff76082d10bc08f5a5c3", "63ec650c260f6d9c752677be8fcc42a496fe7afe",
            "3cddf8dc2f380838e1f65583bcb6af455b6d0fcd", "3a77f2aa3b2884a32b758acc887033d49762c0eb",
            "1d69495bcd6ab86e298323132d30602663596bb0", "c9088d7749cd489c28c66d9af82eda609e1d8e35",
            "f39d2fb646cf91f244be79553ee010db64e53de9", "6a3d88c7e20bdacb766e9024577c72815f09e7bd",
            "4a4bb4ae72549fd21053f7a54f92e8f7aa43ed43", "d9bc170698d948f76f19a221b92fe7b91bde1e08",
            "a150e54983f8027143857e10e29b1be791d5f972", "253e919ebff670af32692ea548de854ae98d82ef",
            "df3d21fe960c7f4c762724b6f170b32adc58fc2f", "988ddc8b521bf7b62763dffc1711d43b846afe0c",
            "3d992791e4ad827eec563aea12d01943f58cb7e2", "5d1a14d4380be83a1265cd7e5867b0f965edb978",
            "2408db4b0c49cdb4a38cba6dbf163b3febd10903", "825e9fc71f7c6a395825d6b2ff967b7904c5fc52",
            "300693bf98e31b41cea140b4e5fa324d0768492c",
        ];
        let mut wots_ends = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
        for (i, s) in wots_end_hex.iter().enumerate() {
            wots_ends[i] = hex20(s);
        }
        let expected_wots_pk0 = hex20("770c530c41be2347255bb23ceb10622f0aab85e1");
        (
            pk_seed,
            tree0,
            leaf0,
            fors_roots,
            expected_fors_pk,
            wots_ends,
            expected_wots_pk0,
        )
    }

    #[test]
    fn spec_vector_finding1_sha512_t_compression_zpq_sha2_160_kat() {
        // Finding 1 spec test vector (`ZPQ-SHA2-160` §3 "Hashes and addresses" / `ZIP 274`
        // §"Specification — Hash functions", KAT case `fixture-key-message-130`):
        //   T(A, X) = first20(SHA-512(S || zeros(108) || A || X))
        let (pk_seed, tree0, leaf0, fors_roots, expected_fors_pk, wots_ends, expected_wots_pk0) =
            zpq_sha2_160_fixture_130_nodes();

        // 1. 18 FORS roots compression (`ADRS_FORS_ROOTS = 4`, 510-byte SHA-512 input).
        let fors_adrs = Adrs::new(0, tree0, ADRS_FORS_ROOTS, leaf0, 0, 0);
        let fors_pk = tweak_hash_slice(&pk_seed, &fors_adrs, &fors_roots);
        assert_eq!(fors_pk, expected_fors_pk);

        // 2. 53 WOTS+C chain endpoints compression (`ADRS_WOTS_PK = 1`, 1,210-byte SHA-512 input).
        let wots_adrs = Adrs::new(0, tree0, ADRS_WOTS_PK, leaf0, 0, 0);
        let wots_pk = tweak_hash_slice(&pk_seed, &wots_adrs, &wots_ends);
        assert_eq!(wots_pk, expected_wots_pk0);
    }

    #[test]
    fn negative_finding1_plain_sha256_or_unpadded_or_trailing_block_tamper_rejected() {
        let (pk_seed, tree0, leaf0, fors_roots, expected_fors_pk, wots_ends, expected_wots_pk0) =
            zpq_sha2_160_fixture_130_nodes();
        let fors_adrs = Adrs::new(0, tree0, ADRS_FORS_ROOTS, leaf0, 0, 0);
        let wots_adrs = Adrs::new(0, tree0, ADRS_WOTS_PK, leaf0, 0, 0);

        // 1. Legacy plain-SHA-256 compression does NOT match spec `T(A, X)`.
        let legacy_sha256_compress = |adrs: &Adrs, items: &[[u8; BONSAI_N]]| -> [u8; BONSAI_N] {
            let mut h = Sha256::new();
            h.update(DOMAIN_TWEAK);
            h.update(&pk_seed);
            h.update(&adrs.bytes);
            for item in items {
                h.update(item);
            }
            truncate20(h.finalize())
        };
        assert_ne!(legacy_sha256_compress(&fors_adrs, &fors_roots), expected_fors_pk);
        assert_ne!(legacy_sha256_compress(&wots_adrs, &wots_ends), expected_wots_pk0);

        // 2. Omitting the 108-byte zero padding in block 0 of SHA-512 does NOT match spec `T(A, X)`.
        let mut unpadded = Vec::new();
        unpadded.extend_from_slice(&pk_seed);
        unpadded.extend_from_slice(&fors_adrs.bytes);
        for r in &fors_roots {
            unpadded.extend_from_slice(r);
        }
        let unpadded_digest = sha512(&unpadded);
        assert_ne!(&unpadded_digest[..BONSAI_N], &expected_fors_pk[..]);

        // 3. Flipping 1 bit in the final multi-block node (FORS root 17 in block 3; WOTS chain 52
        //    in block 9) changes `T(A, X)`.
        let mut bad_fors_roots = fors_roots;
        bad_fors_roots[BONSAI_FORS_K - 1][BONSAI_N - 1] ^= 0x01;
        assert_ne!(tweak_hash_slice(&pk_seed, &fors_adrs, &bad_fors_roots), expected_fors_pk);

        let mut bad_wots_ends = wots_ends;
        bad_wots_ends[BONSAI_WOTS_CHAINS - 1][BONSAI_N - 1] ^= 0x01;
        assert_ne!(tweak_hash_slice(&pk_seed, &wots_adrs, &bad_wots_ends), expected_wots_pk0);

        // 4. End-to-end negative test: a signature whose bottom WOTS+C layer signs a legacy
        //    plain-SHA-256-compressed FORS root (with genuinely derived WOTS+C chains from sk_seed)
        //    is rejected by `verify_bonsai_signature`.
        let kp = BonsaiKeypair::from_seed(&test_seed(0x31), BonsaiProfile::Regular);
        let pk = kp.public_key();
        let ctx = b"Mastercoin:Finding1Neg";
        let msg = b"reject legacy plain-sha256 fors root compression";
        let mut forged = kp.sign(ctx, msg, &[0u8; BONSAI_N]).expect("honest sign");
        assert!(verify_bonsai_signature(&pk, ctx, msg, &forged));

        let parsed = hash_message_and_parse(&forged.randomizer, &pk, ctx, msg);
        // Reconstruct the 18 FORS roots identically to `fors_pk_from_sig`, then compress them with
        // plain SHA-256 instead of SHA-512 `T(A, X)` and re-sign layer 0 honestly with `sk_seed`.
        let leaves_per_tree = 1usize << BONSAI_FORS_A;
        let mut roots = [[0u8; BONSAI_N]; BONSAI_FORS_K];
        for t in 0..BONSAI_FORS_K {
            let mut idx = t * leaves_per_tree + (parsed.fors_indices[t] as usize);
            let leaf_adrs = Adrs::new(0, parsed.layer_trees[0], ADRS_FORS_TREE, parsed.layer_leaves[0], 0, idx as u32);
            let mut node = tweak_hash_one(&pk.pk_seed, &leaf_adrs, &forged.fors_leaves[t]);
            for height in 0..BONSAI_FORS_A {
                let parent_idx = idx / 2;
                let node_adrs = Adrs::new(
                    0,
                    parsed.layer_trees[0],
                    ADRS_FORS_TREE,
                    parsed.layer_leaves[0],
                    (height + 1) as u32,
                    parent_idx as u32,
                );
                node = if (idx & 1) == 0 {
                    tweak_hash_two(&pk.pk_seed, &node_adrs, &node, &forged.fors_auth[t][height])
                } else {
                    tweak_hash_two(&pk.pk_seed, &node_adrs, &forged.fors_auth[t][height], &node)
                };
                idx = parent_idx;
            }
            roots[t] = node;
        }
        let pk_adrs = Adrs::new(0, parsed.layer_trees[0], ADRS_FORS_ROOTS, parsed.layer_leaves[0], 0, 0);
        let mut bad_h = Sha256::new();
        bad_h.update(DOMAIN_TWEAK);
        bad_h.update(&pk.pk_seed);
        bad_h.update(&pk_adrs.bytes);
        for r in &roots {
            bad_h.update(r);
        }
        let legacy_fors_pk = truncate20(bad_h.finalize());
        let (bad_l0_wots, bad_l0_ctr) = wots_c_sign(
            &kp.sk_seed,
            &pk.pk_seed,
            0,
            parsed.layer_trees[0],
            parsed.layer_leaves[0],
            &legacy_fors_pk,
        )
        .expect("sign legacy fors pk");
        forged.ht_wots[0] = bad_l0_wots;
        forged.ht_counters[0] = bad_l0_ctr;
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &forged));
    }

    #[test]
    fn spec_vector_finding2_wots_c_leading_bit_and_bit_offset_1_to_160() {
        // Finding 2 spec test vector (`ZIP 274` §"Specification — Hash functions — Digit hash" &
        // `ZPQ-SHA2-160` §3 "Digits", KAT case `fixture-key-message-130`, layer 0, counter 1157):
        //   G = first20(SHA-256("ZPQ-SHA2-160/WOTS/v1" || S || A || V || be32(1157)))
        //     = 6ddfe2f259f82f3d6b6999f3d6c5f1cbaeec4fa4
        //   Bit 0 = 0 (0x6d = 0b0_110_110_1 -> m_0 = 6, m_1 = 6, ...; 0xa4 = 0b10_100_100 -> m_51 = 4, m_52 = 4).
        let pk_seed = hex20("c7dafd90b356690c2fc2e5f89bbe5174172acde0");
        let fors_pk = hex20("b980707b74480c55b5af42d42a752e08ea161fcd");
        let adrs0 = Adrs::new(0, 11_553, ADRS_WOTS_HASH, 56, 0, 0);
        let counter0: u32 = 1_157;

        let mut h = Sha256::new();
        h.update(b"ZPQ-SHA2-160/WOTS/v1");
        h.update(&pk_seed);
        h.update(&adrs0.bytes);
        h.update(&fors_pk);
        h.update(&counter0.to_be_bytes());
        let g0 = truncate20(h.finalize());
        assert_eq!(g0, hex20("6ddfe2f259f82f3d6b6999f3d6c5f1cbaeec4fa4"));

        let (leading_bit_zero, digits, sum) = parse_wots_c_digit_hash(&g0);
        assert!(leading_bit_zero);
        assert_eq!(sum, BONSAI_WOTS_TARGET_SUM);
        let expected_digits: [u8; BONSAI_WOTS_CHAINS] = [
            6, 6, 7, 3, 7, 7, 0, 5, 7, 1, 1, 3, 1, 7, 6, 0, 2, 7, 4, 7, 5, 3, 2, 6, 6, 4, 6,
            3, 1, 7, 4, 7, 5, 3, 3, 0, 5, 7, 4, 3, 4, 5, 6, 5, 6, 7, 3, 0, 4, 7, 6, 4, 4,
        ];
        assert_eq!(digits, expected_digits);

        // Verify `wots_c_sign` selects the smallest counter satisfying `leading_bit_zero && sum == 232`.
        let sk_seed = [0x33u8; BONSAI_N];
        let (_, chosen_ctr) = wots_c_sign(&sk_seed, &pk_seed, 0, 11_553, 56, &fors_pk)
            .expect("wots_c_sign");
        let (ok_lead, _, ok_sum) = wots_c_digits(&pk_seed, 0, 11_553, 56, &fors_pk, chosen_ctr);
        assert!(ok_lead);
        assert_eq!(ok_sum, BONSAI_WOTS_TARGET_SUM);
        for earlier in 0..chosen_ctr {
            let (lead, _, s) = wots_c_digits(&pk_seed, 0, 11_553, 56, &fors_pk, earlier);
            assert!(!(lead && s == BONSAI_WOTS_TARGET_SUM));
        }
    }

    #[test]
    fn negative_finding2_wots_c_nonzero_leading_bit_and_wrong_offset_rejected() {
        // 1. Official `ZPQ-SHA2-160` negative KAT vector `high-bit-bottom` (`vectors/kat.json` case 8):
        //    digits in bits [1, 160) sum to 232, but bit 0 of G is 1 (`0xc3 & 0x80 != 0`).
        let hb_pk_seed = hex20("28292a2b2c2d2e2f303132333435363738393a3b");
        let hb_fors_pk = hex20("0226d85ad17e5af2a1a19215c33dc7d5a912b4a7");
        let hb_adrs0 = Adrs::new(0, 55_627, ADRS_WOTS_HASH, 73, 0, 0);
        let hb_counter0: u32 = 626;
        let mut h = Sha256::new();
        h.update(b"ZPQ-SHA2-160/WOTS/v1");
        h.update(&hb_pk_seed);
        h.update(&hb_adrs0.bytes);
        h.update(&hb_fors_pk);
        h.update(&hb_counter0.to_be_bytes());
        let hb_g0 = truncate20(h.finalize());
        assert_eq!(hb_g0, hex20("c384eff70cdf8fa61d7f8772427b530de2f37d1f"));
        let (hb_lead_zero, _, hb_sum) = parse_wots_c_digit_hash(&hb_g0);
        assert!(!hb_lead_zero, "leading bit is 1 and must fail leading-bit check");
        assert_eq!(hb_sum, BONSAI_WOTS_TARGET_SUM, "remaining 53 digits still sum to 232");

        // 2. End-to-end negative proofs on a real signature: construct genuinely consistent WOTS+C
        //    chain preimages from `kp.sk_seed` so that without the verifier's leading-bit check
        //    (or without the digit-sum check), the chains would fold to the exact `pk.root`.
        let kp = BonsaiKeypair::from_seed(&test_seed(0x52), BonsaiProfile::Regular);
        let pk = kp.public_key();
        let ctx = b"Mastercoin:Finding2Neg";
        let msg = b"wots+c leading-zero-bit and [1,160) bit-slice enforcement";
        let honest_sig = kp.sign(ctx, msg, &[0u8; BONSAI_N]).expect("honest sign");
        assert!(verify_bonsai_signature(&pk, ctx, msg, &honest_sig));

        let parsed = hash_message_and_parse(&honest_sig.randomizer, &pk, ctx, msg);
        let fors_pk = fors_pk_from_sig(
            &pk.pk_seed,
            parsed.layer_trees[0],
            parsed.layer_leaves[0],
            &parsed.fors_indices,
            &honest_sig.fors_leaves,
            &honest_sig.fors_auth,
        );
        let tree0 = parsed.layer_trees[0];
        let leaf0 = parsed.layer_leaves[0];

        let build_chains_for_digits = |digits: &[u8; BONSAI_WOTS_CHAINS]| {
            let mut chains = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
            for c in 0..BONSAI_WOTS_CHAINS {
                let prf_adrs = Adrs::new(0, tree0, ADRS_WOTS_PRF, leaf0, c as u32, 0);
                let sk_c = prf_sk(&kp.sk_seed, &pk.pk_seed, &prf_adrs);
                chains[c] = wots_chain(&pk.pk_seed, 0, tree0, leaf0, c, sk_c, 0, digits[c] as usize);
            }
            chains
        };

        // Case A: Leading bit == 1 AND sum == 232 (with matching chain preimages that reach `pk.root`!).
        let mut msb1_case = None;
        for ctr in 0..MAX_WOTS_C_COUNTER {
            let (lead_zero, digits, sum) = wots_c_digits(&pk.pk_seed, 0, tree0, leaf0, &fors_pk, ctr);
            if !lead_zero && sum == BONSAI_WOTS_TARGET_SUM {
                msb1_case = Some((ctr, digits));
                break;
            }
        }
        let (ctr_msb1, digits_msb1) = msb1_case.expect("find counter with MSB=1 and sum=232");
        let chains_msb1 = build_chains_for_digits(&digits_msb1);
        assert!(
            wots_c_pk_from_sig(&pk.pk_seed, 0, tree0, leaf0, &fors_pk, &chains_msb1, ctr_msb1)
                .is_none(),
            "wots_c_pk_from_sig must reject leading bit == 1 even when sum == 232"
        );
        let mut sig_msb1 = honest_sig.clone();
        sig_msb1.ht_counters[0] = ctr_msb1;
        sig_msb1.ht_wots[0] = chains_msb1;
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &sig_msb1));

        // Case B: Leading bit == 0 AND sum != 232 (with matching chain preimages that reach `pk.root`!).
        let mut badsum_case = None;
        for ctr in 0..MAX_WOTS_C_COUNTER {
            let (lead_zero, digits, sum) = wots_c_digits(&pk.pk_seed, 0, tree0, leaf0, &fors_pk, ctr);
            if lead_zero && sum != BONSAI_WOTS_TARGET_SUM {
                badsum_case = Some((ctr, digits));
                break;
            }
        }
        let (ctr_badsum, digits_badsum) = badsum_case.expect("find counter with MSB=0 and sum!=232");
        let mut sig_badsum = honest_sig.clone();
        sig_badsum.ht_counters[0] = ctr_badsum;
        sig_badsum.ht_wots[0] = build_chains_for_digits(&digits_badsum);
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &sig_badsum));

        // Case C: Legacy bits [0, 159) offset (sum == 232 under [0, 159), sum != 232 under [1, 160)).
        let legacy_digits_0_159 = |ctr: u32| -> ([u8; BONSAI_WOTS_CHAINS], u32) {
            let adrs = Adrs::new(0, tree0, ADRS_WOTS_C_DIGEST, leaf0, ctr, 0);
            let mut hh = Sha256::new();
            hh.update(DOMAIN_TWEAK);
            hh.update(&pk.pk_seed);
            hh.update(&adrs.bytes);
            hh.update(&fors_pk);
            let digest = hh.finalize();
            let mut digits = [0u8; BONSAI_WOTS_CHAINS];
            let mut s = 0u32;
            let mut bit_pos = 0usize;
            for slot in &mut digits {
                let mut d = 0u8;
                for _ in 0..3 {
                    let b = digest[bit_pos / 8];
                    d = (d << 1) | ((b >> (7 - (bit_pos % 8))) & 1);
                    bit_pos += 1;
                }
                *slot = d;
                s += d as u32;
            }
            (digits, s)
        };
        let mut legacy_offset_case = None;
        for ctr in 0..MAX_WOTS_C_COUNTER {
            let (old_digits, old_sum) = legacy_digits_0_159(ctr);
            let (new_lead, _, new_sum) = wots_c_digits(&pk.pk_seed, 0, tree0, leaf0, &fors_pk, ctr);
            if old_sum == BONSAI_WOTS_TARGET_SUM && new_lead && new_sum != BONSAI_WOTS_TARGET_SUM {
                legacy_offset_case = Some((ctr, old_digits));
                break;
            }
        }
        let (ctr_old_off, digits_old_off) =
            legacy_offset_case.expect("find counter valid only under legacy [0,159) slice");
        let mut sig_old_off = honest_sig;
        sig_old_off.ht_counters[0] = ctr_old_off;
        sig_old_off.ht_wots[0] = build_chains_for_digits(&digits_old_off);
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &sig_old_off));
    }

    #[test]
    fn spec_vector_finding3_counter_then_chains_wire_layout() {
        // Finding 3 spec test vector (`ZIP 274` §"Specification — Encoding" / `ZPQ-SHA2-160` §7
        // "Signature layout", field slices from KAT case `fixture-key-message-130`):
        //   0..20      : Randomizer R
        //   20..3980   : 18 FORS proofs (220 B each)
        //   3980..5044 : Layer 0 counter (3980..3984) then 53 chain values (3984..5044)
        //   5044..5204 : Layer 0 auth path (8 siblings; last omitted sibling at 5184..5204)
        //   5204..6268 : Layer 1 counter (5204..5208) then 53 chain values (5208..6268)
        //   6268..6428 : Layer 1 auth path (8 siblings; last omitted sibling at 6408..6428)
        //   6428..7492 : Layer 2 counter (6428..6432) then 53 chain values (6432..7492)
        //   7492..7812 : Layer 2 auth path (16 siblings; 7 omitted siblings at 7672..7812)
        let r_kat = hex20("c4fde26a9c7d97c5bd3ad47bdd92b9622eeb343f");
        let l0_c0 = hex20("494111dad3d904d78250d66301484c05866a4404");
        let l0_c52 = hex20("0fc249ef08817592923a269379cd21d476c26f83");
        let l1_c0 = hex20("44d340685da4055de895380c87bff15c0c8da29e");
        let l2_c0 = hex20("b64a33294660d54d457a03615bd6f30f23fc309e");
        let omitted: [[u8; BONSAI_N]; 9] = [
            hex20("d5688715eed023a0b605630b521b659f67b8a262"),
            hex20("bf406d586d738caadb4a8fa87eddab6c4099ecdc"),
            hex20("e382aab1def502d1898ab8a6c08706205f7ecb8f"),
            hex20("ae9dbf057f7956e9bb62d8cad44246ddca62aebf"),
            hex20("3927b0a5f1c3b17b4ff8e270fe0adca180de21bb"),
            hex20("8ebd25d5f01c949fddc12810d706b2736a117a60"),
            hex20("a383d2bb54b0f89799b4c5256072b38c8f226fa5"),
            hex20("4f5b6d9d1f3f671fb2cb37757eaead8efba67558"),
            hex20("2a2c26e005cd84838230dd0e5fae4011d4157389"),
        ];

        let mut wire = vec![0u8; BONSAI_SIG_BYTES];
        wire[0..20].copy_from_slice(&r_kat);
        wire[3980..3984].copy_from_slice(&1_157u32.to_be_bytes());
        wire[3984..4004].copy_from_slice(&l0_c0);
        wire[5024..5044].copy_from_slice(&l0_c52);
        wire[5184..5204].copy_from_slice(&omitted[0]);

        wire[5204..5208].copy_from_slice(&1_664u32.to_be_bytes());
        wire[5208..5228].copy_from_slice(&l1_c0);
        wire[6408..6428].copy_from_slice(&omitted[1]);

        wire[6428..6432].copy_from_slice(&5_573u32.to_be_bytes());
        wire[6432..6452].copy_from_slice(&l2_c0);
        for (k, sib) in omitted[2..].iter().enumerate() {
            let start = 7672 + k * BONSAI_N;
            wire[start..start + BONSAI_N].copy_from_slice(sib);
        }

        let parsed = BonsaiSignature::from_bytes(&wire).expect("decode spec layout");
        assert_eq!(parsed.randomizer, r_kat);
        assert_eq!(parsed.ht_counters, [1_157, 1_664, 5_573]);
        assert_eq!(parsed.ht_wots[0][0], l0_c0);
        assert_eq!(parsed.ht_wots[0][52], l0_c52);
        assert_eq!(parsed.ht_auth[0][7], omitted[0]);
        assert_eq!(parsed.ht_wots[1][0], l1_c0);
        assert_eq!(parsed.ht_auth[1][7], omitted[1]);
        assert_eq!(parsed.ht_wots[2][0], l2_c0);
        for (k, sib) in omitted[2..].iter().enumerate() {
            assert_eq!(&parsed.ht_auth[2][9 + k], sib);
        }
        assert_eq!(parsed.to_bytes(), wire);

        // Verify live signed `BonsaiSignature::to_bytes()` places counters at [3980, 5204, 6428].
        let kp = BonsaiKeypair::from_seed(&test_seed(0x63), BonsaiProfile::Regular);
        let sig = kp.sign(b"ctx", b"layout check", &[0u8; BONSAI_N]).expect("sign");
        let encoded = sig.to_bytes();
        assert_eq!(&encoded[3980..3984], &sig.ht_counters[0].to_be_bytes());
        assert_eq!(&encoded[3984..4004], &sig.ht_wots[0][0]);
        assert_eq!(&encoded[5024..5044], &sig.ht_wots[0][52]);
        assert_eq!(&encoded[5044..5064], &sig.ht_auth[0][0]);
        assert_eq!(&encoded[5204..5208], &sig.ht_counters[1].to_be_bytes());
        assert_eq!(&encoded[5208..5228], &sig.ht_wots[1][0]);
        assert_eq!(&encoded[6428..6432], &sig.ht_counters[2].to_be_bytes());
        assert_eq!(&encoded[6432..6452], &sig.ht_wots[2][0]);
    }

    #[test]
    fn negative_finding3_legacy_chains_then_counter_layout_rejected() {
        // Serialize a valid signature in the broken legacy `chains-then-counter` order and prove
        // `from_bytes` + `verify_bonsai_signature` reject it.
        let kp = BonsaiKeypair::from_seed(&test_seed(0x64), BonsaiProfile::Regular);
        let pk = kp.public_key();
        let ctx = b"Mastercoin:Finding3Neg";
        let msg = b"reject legacy chains-then-counter wire encoding";
        let sig = kp.sign(ctx, msg, &[0u8; BONSAI_N]).expect("sign");
        assert!(verify_bonsai_signature(&pk, ctx, msg, &sig));

        let mut legacy_bytes = Vec::with_capacity(BONSAI_SIG_BYTES);
        legacy_bytes.extend_from_slice(&sig.randomizer);
        for t in 0..BONSAI_FORS_K {
            legacy_bytes.extend_from_slice(&sig.fors_leaves[t]);
            for j in 0..BONSAI_FORS_A {
                legacy_bytes.extend_from_slice(&sig.fors_auth[t][j]);
            }
        }
        for layer in 0..BONSAI_HT_LAYERS {
            // Broken pre-fix order: 53 chains BEFORE 4-byte counter.
            for c in 0..BONSAI_WOTS_CHAINS {
                legacy_bytes.extend_from_slice(&sig.ht_wots[layer][c]);
            }
            legacy_bytes.extend_from_slice(&sig.ht_counters[layer].to_be_bytes());
            for node in &sig.ht_auth[layer] {
                legacy_bytes.extend_from_slice(node);
            }
        }
        assert_eq!(legacy_bytes.len(), BONSAI_SIG_BYTES);
        assert_ne!(legacy_bytes, sig.to_bytes());

        let misdecoded = BonsaiSignature::from_bytes(&legacy_bytes).expect("exact 7812 bytes");
        assert_ne!(misdecoded, sig);
        assert!(!verify_bonsai_signature(&pk, ctx, msg, &misdecoded));
    }
}
