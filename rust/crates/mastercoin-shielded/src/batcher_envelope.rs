//! Zero-dependency client primitives for Mastercoin zero-fee L2 batching,
//! `MCPM2` unified privacy note envelopes, and BabyBear `Poseidon2<24>` note
//! commitment verification (`#![forbid(unsafe_code)]`, pure `std`).
//!
//! Keeps `mastercoin-desktop`, `mastercoin-mobile-ffi`, and other core wallet
//! crates strictly free of external `crates.io` dependencies (enforced by
//! `contrib/mastercoin/tools/skeptic_verify.py`) while providing exact
//! bit-for-bit parity with `mastercoin-stark` (`p3-baby-bear = "=0.8.0"`
//! `default_babybear_poseidon2_24`) and `mastercoin-batcher`.

#![forbid(unsafe_code)]

use crate::keccak::{sha3_256, shake256};
use crate::pq_kem::{x25519, x25519_base};
use crate::secp256k1::fill_os_random;
use crate::sha256::sha256;
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};

/// BabyBear prime `p = 2^31 - 2^27 + 1 = 2013265921`.
pub const BABY_BEAR_P: u32 = 0x7800_0001;
const P_U64: u64 = BABY_BEAR_P as u64;
/// Multiplicative inverse of 2 modulo BabyBear (`(P + 1) / 2`).
const INV_2: u32 = (BABY_BEAR_P + 1) / 2;

/// SAFE sponge protocol domain constants matching `mastercoin-stark::params`.
const PROTO_0: u32 = 0x383c_3c16;
const PROTO_1: u32 = 0x1b84_bae6;
const OP_TAG_NOTE: u32 = 0x02;

/// `MCPM2` wire envelope constants (121 bytes total).
pub const ENVELOPE_V2_MAGIC: [u8; 4] = *b"MCP2";
pub const ENVELOPE_V2_VERSION: u8 = 2;
pub const ENVELOPE_V2_PLAINTEXT_LEN: usize = 50;
pub const ENVELOPE_V2_LEN: usize = 4 + 1 + 2 + 32 + ENVELOPE_V2_PLAINTEXT_LEN + 32;

/// Domain tag and limits for zero-fee transfer micro-PoW commitments.
pub const ZERO_FEE_POW_DOMAIN: &[u8] = b"MSC_ZERO_FEE_POW_V1";
pub const MAX_POW_DIFFICULTY_BITS: u8 = 28;
pub const MAX_SENDER_TAG_LEN: usize = 128;

/// Chain identity bound into `MCPM2` envelopes and STARK SAFE sponge headers.
/// Matches `mastercoin_ledger_core::LedgerNetwork` byte-for-byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum LedgerNetwork {
    #[default]
    Mainnet = 0x00,
    Testnet = 0x01,
    Signet = 0x02,
    Regtest = 0x03,
}

impl LedgerNetwork {
    pub fn tag_byte(self) -> u8 {
        self as u8
    }

    /// STARK `chain_id` bound into every SAFE sponge header: `"MSC\0" | tag`.
    pub fn chain_id(self) -> u32 {
        0x4D53_4300 | u32::from(self.tag_byte())
    }

    pub fn from_tag_byte(tag: u8) -> Option<Self> {
        match tag {
            0x00 => Some(LedgerNetwork::Mainnet),
            0x01 => Some(LedgerNetwork::Testnet),
            0x02 => Some(LedgerNetwork::Signet),
            0x03 => Some(LedgerNetwork::Regtest),
            _ => None,
        }
    }
}

/// Canonical 32-byte STARK digest: 8 big-endian BabyBear words, each strictly `< BABY_BEAR_P`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkDigest(pub [u32; 8]);

impl StarkDigest {
    pub fn zero() -> Self {
        StarkDigest([0; 8])
    }

    pub fn from_words(words: [u32; 8]) -> Result<Self, String> {
        for w in words {
            if w >= BABY_BEAR_P {
                return Err("non-canonical BabyBear field element (>= p)".to_string());
            }
        }
        Ok(StarkDigest(words))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, String> {
        let mut words = [0u32; 8];
        for i in 0..8 {
            words[i] = u32::from_be_bytes([
                bytes[i * 4],
                bytes[i * 4 + 1],
                bytes[i * 4 + 2],
                bytes[i * 4 + 3],
            ]);
        }
        Self::from_words(words)
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, w) in self.0.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// Output note opening used to compute a canonical Poseidon2 BabyBear note commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputNoteWitness {
    pub amount: u64,
    pub pk_hash: StarkDigest,
    pub salt: StarkDigest,
}

impl OutputNoteWitness {
    pub fn commitment(&self, network: LedgerNetwork, asset: u32) -> StarkDigest {
        hash_note(network, asset, self.amount, &self.pk_hash, &self.salt)
    }
}

// ============================================================================
// Pure-std BabyBear Poseidon2<24> matching `p3-baby-bear = "=0.8.0"`
// `default_babybear_poseidon2_24` (width 24, S-box x^7, 4+4 external, 21 internal)
// ============================================================================

#[inline(always)]
const fn bb_add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= BABY_BEAR_P {
        s - BABY_BEAR_P
    } else {
        s
    }
}

#[inline(always)]
const fn bb_sub(a: u32, b: u32) -> u32 {
    if a >= b {
        a - b
    } else {
        a + BABY_BEAR_P - b
    }
}

#[inline(always)]
const fn bb_mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % P_U64) as u32
}

#[inline(always)]
const fn bb_double(a: u32) -> u32 {
    bb_add(a, a)
}

#[inline(always)]
const fn bb_sbox7(x: u32) -> u32 {
    let x2 = bb_mul(x, x);
    let x3 = bb_mul(x2, x);
    let x4 = bb_mul(x2, x2);
    bb_mul(x4, x3)
}

const fn bb_inv_2exp(k: u32) -> u32 {
    let mut acc = 1u32;
    let mut i = 0u32;
    while i < k {
        acc = bb_mul(acc, INV_2);
        i += 1;
    }
    acc
}

const INV_2_1: u32 = bb_inv_2exp(1);
const INV_2_2: u32 = bb_inv_2exp(2);
const INV_2_3: u32 = bb_inv_2exp(3);
const INV_2_4: u32 = bb_inv_2exp(4);
const INV_2_5: u32 = bb_inv_2exp(5);
const INV_2_6: u32 = bb_inv_2exp(6);
const INV_2_7: u32 = bb_inv_2exp(7);
const INV_2_8: u32 = bb_inv_2exp(8);
const INV_2_9: u32 = bb_inv_2exp(9);
const INV_2_27: u32 = bb_inv_2exp(27);

const _: () = {
    assert!(bb_mul(INV_2_1, 1 << 1) == 1);
    assert!(bb_mul(INV_2_8, 1 << 8) == 1);
    assert!(bb_mul(INV_2_27, 1 << 27) == 1);
};

/// Grain LFSR round constants from `p3-baby-bear 0.8.0` (`BABYBEAR_POSEIDON2_RC_24_*`).
const RC_24_EXTERNAL_INITIAL: [[u32; 24]; 4] = [
    [
        0x0fa20c37, 0x0795bb97, 0x12c60b9c, 0x0eabd88e, 0x096485ca, 0x07093527, 0x1b1d4e50,
        0x30a01ace, 0x3bd86f5a, 0x69af7c28, 0x3f94775f, 0x731560e8, 0x465a0ecd, 0x574ef807,
        0x62fd4870, 0x52ccfe44, 0x14772b14, 0x4dedf371, 0x260acd7c, 0x1f51dc58, 0x75125532,
        0x686a4d7b, 0x54bac179, 0x31947706,
    ],
    [
        0x29799d3b, 0x6e01ae90, 0x203a7a64, 0x4f7e25be, 0x72503f77, 0x45bd3b69, 0x769bd6b4,
        0x5a867f08, 0x4fdba082, 0x251c4318, 0x28f06201, 0x6788c43a, 0x4c6d6a99, 0x357784a8,
        0x2abaf051, 0x770f7de6, 0x1794b784, 0x4796c57a, 0x724b7a10, 0x449989a7, 0x64935cf1,
        0x59e14aac, 0x0e620bb8, 0x3af5a33b,
    ],
    [
        0x4465cc0e, 0x019df68f, 0x4af8d068, 0x08784f82, 0x0cefdeae, 0x6337a467, 0x32fa7a16,
        0x486f62d6, 0x386a7480, 0x20f17c4a, 0x54e50da8, 0x2012cf03, 0x5fe52950, 0x09afb6cd,
        0x2523044e, 0x5c54d0ef, 0x71c01f3c, 0x60b2c4fb, 0x4050b379, 0x5e6a70a5, 0x418543f5,
        0x71debe56, 0x1aad2994, 0x3368a483,
    ],
    [
        0x07a86f3a, 0x5ea43ff1, 0x2443780e, 0x4ce444f7, 0x146f9882, 0x3132b089, 0x197ea856,
        0x667030c3, 0x2317d5dc, 0x0c2c48a7, 0x56b2df66, 0x67bd81e9, 0x4fcdfb19, 0x4baaef32,
        0x0328d30a, 0x6235760d, 0x12432912, 0x0a49e258, 0x030e1b70, 0x48caeb03, 0x49e4d9e9,
        0x1051b5c6, 0x6a36dbbe, 0x4cff27a5,
    ],
];

const RC_24_EXTERNAL_FINAL: [[u32; 24]; 4] = [
    [
        0x032959ad, 0x2b18af6a, 0x55d3dc8c, 0x43bd26c8, 0x0c41595f, 0x7048d2e2, 0x00db8983,
        0x2af563d7, 0x6e84758f, 0x611d64e1, 0x1f9977e2, 0x64163a0a, 0x5c5fc27b, 0x02e22561,
        0x3a2d75db, 0x1ba7b71a, 0x34343f64, 0x7406b35d, 0x19df8299, 0x6ff4480a, 0x514a81c8,
        0x57ab52ce, 0x6ad69f52, 0x3e0c0e0d,
    ],
    [
        0x48126114, 0x2a9d62cc, 0x17441f23, 0x485762bb, 0x2f218674, 0x06fdc64a, 0x0861b7f2,
        0x3b36eee6, 0x70a11040, 0x04b31737, 0x3722a872, 0x2a351c63, 0x623560dc, 0x62584ab2,
        0x382c7c04, 0x3bf9edc7, 0x0e38fe51, 0x376f3b10, 0x5381e178, 0x3afc61c7, 0x5c1bcb4d,
        0x6643ce1f, 0x2d0af1c1, 0x08f583cc,
    ],
    [
        0x5d6ff60f, 0x6324c1e5, 0x74412fb7, 0x70c0192e, 0x0b72f141, 0x4067a111, 0x57388c4f,
        0x351009ec, 0x0974c159, 0x539a58b3, 0x038c0cff, 0x476c0392, 0x3f7bc15f, 0x4491dd2c,
        0x4d1fef55, 0x04936ae3, 0x58214dd4, 0x683c6aad, 0x1b42f16b, 0x6dc79135, 0x2d4e71ec,
        0x3e2946ea, 0x59dce8db, 0x6cee892a,
    ],
    [
        0x47f07350, 0x7106ce93, 0x3bd4a7a9, 0x2bfe636a, 0x430011e9, 0x001cd66a, 0x307faf5b,
        0x0d9ef3fe, 0x6d40043a, 0x2e8f470c, 0x1b6865e8, 0x0c0e6c01, 0x4d41981f, 0x423b9d3d,
        0x410408cc, 0x263f0884, 0x5311bbd0, 0x4dae58d8, 0x30401cea, 0x09afa575, 0x4b3d5b42,
        0x63ac0b37, 0x5fe5bb14, 0x5244e9d4,
    ],
];

const RC_24_INTERNAL: [u32; 21] = [
    0x1da78ec2, 0x730b0924, 0x3eb56cf3, 0x5bd93073, 0x37204c97, 0x51642d89, 0x66e943e8,
    0x1a3e72de, 0x70beb1e9, 0x30ff3b3f, 0x4240d1c4, 0x12647b8d, 0x65d86965, 0x49ef4d7c,
    0x47785697, 0x46b3969f, 0x5c7b7a0e, 0x7078fc60, 0x4f22d482, 0x482a9aee, 0x6beb839d,
];

#[inline]
fn apply_mat4(x: &mut [u32]) {
    let t01 = bb_add(x[0], x[1]);
    let t23 = bb_add(x[2], x[3]);
    let t0123 = bb_add(t01, t23);
    let t01123 = bb_add(t0123, x[1]);
    let t01233 = bb_add(t0123, x[3]);
    let x0 = x[0];
    let x2 = x[2];
    x[3] = bb_add(t01233, bb_double(x0));
    x[1] = bb_add(t01123, bb_double(x2));
    x[0] = bb_add(t01123, t01);
    x[2] = bb_add(t01233, t23);
}

#[inline]
fn mds_light_24(state: &mut [u32; 24]) {
    for chunk in state.chunks_exact_mut(4) {
        apply_mat4(chunk);
    }
    let mut sums = [0u32; 4];
    for k in 0..4 {
        let mut s = 0u32;
        for j in (0..24).step_by(4) {
            s = bb_add(s, state[j + k]);
        }
        sums[k] = s;
    }
    for (i, elem) in state.iter_mut().enumerate() {
        *elem = bb_add(*elem, sums[i % 4]);
    }
}

/// Pure-`std` `Poseidon2BabyBear<24>` permutation matching
/// `p3_baby_bear::default_babybear_poseidon2_24()` (`=0.8.0`).
pub fn poseidon2_permute_24(state: &mut [u32; 24]) {
    for elem in state.iter_mut() {
        *elem %= BABY_BEAR_P;
    }

    // Initial external layer: leading MDS + 4 full rounds.
    mds_light_24(state);
    for rc in &RC_24_EXTERNAL_INITIAL {
        for i in 0..24 {
            state[i] = bb_sbox7(bb_add(state[i], rc[i] % BABY_BEAR_P));
        }
        mds_light_24(state);
    }

    // Internal layer: 21 partial rounds with BabyBear24 diagonal V.
    for &rc in &RC_24_INTERNAL {
        state[0] = bb_sbox7(bb_add(state[0], rc % BABY_BEAR_P));
        let mut part_sum = 0u32;
        for &v in &state[1..] {
            part_sum = bb_add(part_sum, v);
        }
        let sum = bb_add(part_sum, state[0]);
        state[0] = bb_sub(part_sum, state[0]);
        state[1] = bb_add(state[1], sum);
        state[2] = bb_add(bb_double(state[2]), sum);
        state[3] = bb_add(bb_mul(state[3], INV_2_1), sum);
        state[4] = bb_add(sum, bb_add(bb_double(state[4]), state[4]));
        state[5] = bb_add(sum, bb_double(bb_double(state[5])));
        state[6] = bb_sub(sum, bb_mul(state[6], INV_2_1));
        state[7] = bb_sub(sum, bb_add(bb_double(state[7]), state[7]));
        state[8] = bb_sub(sum, bb_double(bb_double(state[8])));
        state[9] = bb_add(bb_mul(state[9], INV_2_8), sum);
        state[10] = bb_add(bb_mul(state[10], INV_2_2), sum);
        state[11] = bb_add(bb_mul(state[11], INV_2_3), sum);
        state[12] = bb_add(bb_mul(state[12], INV_2_4), sum);
        state[13] = bb_add(bb_mul(state[13], INV_2_7), sum);
        state[14] = bb_add(bb_mul(state[14], INV_2_9), sum);
        state[15] = bb_add(bb_mul(state[15], INV_2_27), sum);
        state[16] = bb_sub(sum, bb_mul(state[16], INV_2_8));
        state[17] = bb_sub(sum, bb_mul(state[17], INV_2_2));
        state[18] = bb_sub(sum, bb_mul(state[18], INV_2_3));
        state[19] = bb_sub(sum, bb_mul(state[19], INV_2_4));
        state[20] = bb_sub(sum, bb_mul(state[20], INV_2_5));
        state[21] = bb_sub(sum, bb_mul(state[21], INV_2_6));
        state[22] = bb_sub(sum, bb_mul(state[22], INV_2_7));
        state[23] = bb_sub(sum, bb_mul(state[23], INV_2_27));
    }

    // Terminal external layer: 4 full rounds.
    for rc in &RC_24_EXTERNAL_FINAL {
        for i in 0..24 {
            state[i] = bb_sbox7(bb_add(state[i], rc[i] % BABY_BEAR_P));
        }
        mds_light_24(state);
    }
}

/// Canonical `H_note(asset, amount, pk_hash, salt)` matching `mastercoin_stark::poseidon2::hash_note`.
pub fn hash_note(
    network: LedgerNetwork,
    asset: u32,
    amount: u64,
    pk_hash: &StarkDigest,
    salt: &StarkDigest,
) -> StarkDigest {
    let mut inputs = [0u32; 22];
    inputs[0] = (asset >> 16) & 0xFFFF;
    inputs[1] = asset & 0xFFFF;
    inputs[2] = ((amount >> 48) & 0xFFFF) as u32;
    inputs[3] = ((amount >> 32) & 0xFFFF) as u32;
    inputs[4] = ((amount >> 16) & 0xFFFF) as u32;
    inputs[5] = (amount & 0xFFFF) as u32;
    inputs[6..14].copy_from_slice(&pk_hash.0);
    inputs[14..22].copy_from_slice(&salt.0);

    let chain = network.chain_id();
    let mut state = [0u32; 24];
    state[16] = PROTO_0;
    state[17] = PROTO_1;
    state[18] = OP_TAG_NOTE;
    state[19] = u32::from(network.tag_byte());
    state[20] = (chain >> 16) & 0xFFFF;
    state[21] = chain & 0xFFFF;
    state[22] = 22;
    state[23] = 1;

    for i in 0..16 {
        state[i] = bb_add(state[i], inputs[i] % BABY_BEAR_P);
    }
    poseidon2_permute_24(&mut state);
    for i in 0..6 {
        state[i] = bb_add(state[i], inputs[16 + i] % BABY_BEAR_P);
    }
    poseidon2_permute_24(&mut state);

    let mut out = [0u32; 8];
    out.copy_from_slice(&state[0..8]);
    StarkDigest(out)
}

// ============================================================================
// `MCPM2` Unified Privacy Note Envelope (2-byte view-tag + Janus + TxViewKey)
// ============================================================================

/// Decrypted note payload verified against an on-chain commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosedPayment {
    pub network: LedgerNetwork,
    pub asset: u32,
    pub amount: u64,
    pub salt: StarkDigest,
    pub commitment: [u8; 32],
}

/// Per-transaction selective disclosure key (`tvk`).
#[derive(Clone)]
pub struct TxViewKey {
    shared_secret: SecretBytes<32>,
    pub recipient_vpk: [u8; 32],
    pub commitment: [u8; 32],
}

impl std::fmt::Debug for TxViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxViewKey")
            .field("shared_secret", &"[redacted]")
            .field("recipient_vpk", &self.recipient_vpk)
            .field("commitment", &self.commitment)
            .finish()
    }
}

impl TxViewKey {
    pub fn to_bytes(&self) -> [u8; 96] {
        let mut out = [0u8; 96];
        out[0..32].copy_from_slice(self.shared_secret.as_bytes());
        out[32..64].copy_from_slice(&self.recipient_vpk);
        out[64..96].copy_from_slice(&self.commitment);
        out
    }

    pub fn from_bytes(raw: &[u8; 96]) -> Self {
        let mut ss = [0u8; 32];
        let mut vpk = [0u8; 32];
        let mut cm = [0u8; 32];
        ss.copy_from_slice(&raw[0..32]);
        vpk.copy_from_slice(&raw[32..64]);
        cm.copy_from_slice(&raw[64..96]);
        let secret = SecretBytes::new(ss);
        zeroize_bytes(&mut ss);
        Self {
            shared_secret: secret,
            recipient_vpk: vpk,
            commitment: cm,
        }
    }
}

fn derive_view_tag(shared_secret: &[u8; 32]) -> [u8; 2] {
    let mut pre = Vec::with_capacity(15 + 32);
    pre.extend_from_slice(b"MSC_VIEW_TAG_V2");
    pre.extend_from_slice(shared_secret);
    let h = sha3_256(&pre);
    zeroize_bytes(&mut pre);
    [h[0], h[1]]
}

fn derive_janus_keys(
    shared_secret: &[u8; 32],
    recipient_vpk: &[u8; 32],
    eph_pk: &[u8; 32],
    commitment: &[u8; 32],
) -> (SecretBytes<32>, SecretBytes<32>) {
    let mut pre_enc = Vec::with_capacity(15 + 128);
    pre_enc.extend_from_slice(b"MSC_ENV_ENC_V2_");
    pre_enc.extend_from_slice(shared_secret);
    pre_enc.extend_from_slice(recipient_vpk);
    pre_enc.extend_from_slice(eph_pk);
    pre_enc.extend_from_slice(commitment);
    let mut enc_raw = sha3_256(&pre_enc);
    let enc_key = SecretBytes::new(enc_raw);
    zeroize_bytes(&mut enc_raw);
    zeroize_bytes(&mut pre_enc);

    let mut pre_mac = Vec::with_capacity(15 + 128);
    pre_mac.extend_from_slice(b"MSC_ENV_MAC_V2_");
    pre_mac.extend_from_slice(shared_secret);
    pre_mac.extend_from_slice(recipient_vpk);
    pre_mac.extend_from_slice(eph_pk);
    pre_mac.extend_from_slice(commitment);
    let mut mac_raw = sha3_256(&pre_mac);
    let mac_key = SecretBytes::new(mac_raw);
    zeroize_bytes(&mut mac_raw);
    zeroize_bytes(&mut pre_mac);

    (enc_key, mac_key)
}

fn compute_envelope_mac(
    mac_key: &[u8; 32],
    commitment: &[u8; 32],
    eph_pk: &[u8; 32],
    view_tag: &[u8; 2],
    ciphertext: &[u8; ENVELOPE_V2_PLAINTEXT_LEN],
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(15 + 32 + 32 + 32 + 2 + ENVELOPE_V2_PLAINTEXT_LEN);
    pre.extend_from_slice(b"MSC_ENV_TAG_V2_");
    pre.extend_from_slice(mac_key);
    pre.extend_from_slice(commitment);
    pre.extend_from_slice(eph_pk);
    pre.extend_from_slice(view_tag);
    pre.extend_from_slice(ciphertext);
    let out = sha3_256(&pre);
    zeroize_bytes(&mut pre);
    out
}

/// Encrypt a 121-byte `MCPM2` note envelope bound to `(recipient_vpk, commitment)` and return
/// both the envelope and its per-transaction [`TxViewKey`].
pub fn encrypt_envelope_v2(
    network: LedgerNetwork,
    recipient_vpk: &[u8; 32],
    asset: u32,
    amount: u64,
    salt: &StarkDigest,
    commitment: &[u8; 32],
) -> Result<([u8; ENVELOPE_V2_LEN], TxViewKey), String> {
    if recipient_vpk.iter().all(|&b| b == 0) {
        return Err("recipient viewing pubkey is all-zero".into());
    }
    let mut eph_sk = [0u8; 32];
    fill_os_random(&mut eph_sk);
    let eph_pk = x25519_base(&eph_sk);
    let mut shared_raw = x25519(&eph_sk, recipient_vpk);
    zeroize_bytes(&mut eph_sk);
    if shared_raw.iter().all(|&b| b == 0) {
        return Err("low-order X25519 recipient viewing pubkey rejected".into());
    }

    let view_tag = derive_view_tag(&shared_raw);
    let (enc_key, mac_key) = derive_janus_keys(&shared_raw, recipient_vpk, &eph_pk, commitment);

    let mut plain = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    plain[0] = network.tag_byte();
    plain[1..5].copy_from_slice(&asset.to_le_bytes());
    plain[5..13].copy_from_slice(&amount.to_le_bytes());
    plain[13..45].copy_from_slice(&salt.to_bytes());

    let mut stream = shake256(enc_key.as_bytes(), ENVELOPE_V2_PLAINTEXT_LEN);
    let mut ct = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    for i in 0..ENVELOPE_V2_PLAINTEXT_LEN {
        ct[i] = plain[i] ^ stream[i];
    }
    zeroize_bytes(&mut plain);
    zeroize_bytes(&mut stream);

    let mac = compute_envelope_mac(mac_key.as_bytes(), commitment, &eph_pk, &view_tag, &ct);

    let mut out = [0u8; ENVELOPE_V2_LEN];
    out[0..4].copy_from_slice(&ENVELOPE_V2_MAGIC);
    out[4] = ENVELOPE_V2_VERSION;
    out[5..7].copy_from_slice(&view_tag);
    out[7..39].copy_from_slice(&eph_pk);
    out[39..89].copy_from_slice(&ct);
    out[89..121].copy_from_slice(&mac);

    let tvk = TxViewKey {
        shared_secret: SecretBytes::new(shared_raw),
        recipient_vpk: *recipient_vpk,
        commitment: *commitment,
    };
    zeroize_bytes(&mut shared_raw);
    Ok((out, tvk))
}

fn decrypt_with_shared_secret(
    shared_secret: &[u8; 32],
    recipient_vpk: &[u8; 32],
    envelope: &[u8],
    commitment: &[u8; 32],
) -> Result<Option<DisclosedPayment>, String> {
    if envelope.len() != ENVELOPE_V2_LEN
        || envelope[0..4] != ENVELOPE_V2_MAGIC
        || envelope[4] != ENVELOPE_V2_VERSION
    {
        return Ok(None);
    }
    let view_tag = [envelope[5], envelope[6]];
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&envelope[7..39]);
    let mut ct = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    ct.copy_from_slice(&envelope[39..89]);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&envelope[89..121]);

    let expected_tag = derive_view_tag(shared_secret);
    if !ct_eq_bytes(&view_tag, &expected_tag) {
        return Ok(None);
    }

    let (enc_key, mac_key) = derive_janus_keys(shared_secret, recipient_vpk, &eph_pk, commitment);
    let expected_mac = compute_envelope_mac(mac_key.as_bytes(), commitment, &eph_pk, &view_tag, &ct);
    if !ct_eq_bytes(&mac, &expected_mac) {
        return Ok(None);
    }

    let mut stream = shake256(enc_key.as_bytes(), ENVELOPE_V2_PLAINTEXT_LEN);
    let mut plain = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    for i in 0..ENVELOPE_V2_PLAINTEXT_LEN {
        plain[i] = ct[i] ^ stream[i];
    }
    zeroize_bytes(&mut stream);

    if plain[45..50] != [0u8; 5] {
        zeroize_bytes(&mut plain);
        return Ok(None);
    }
    let Some(network) = LedgerNetwork::from_tag_byte(plain[0]) else {
        zeroize_bytes(&mut plain);
        return Ok(None);
    };
    let asset = u32::from_le_bytes([plain[1], plain[2], plain[3], plain[4]]);
    let amount = u64::from_le_bytes([
        plain[5], plain[6], plain[7], plain[8], plain[9], plain[10], plain[11], plain[12],
    ]);
    let mut salt_bytes = [0u8; 32];
    salt_bytes.copy_from_slice(&plain[13..45]);
    zeroize_bytes(&mut plain);

    let Ok(salt) = StarkDigest::from_bytes(&salt_bytes) else {
        zeroize_bytes(&mut salt_bytes);
        return Ok(None);
    };
    zeroize_bytes(&mut salt_bytes);

    Ok(Some(DisclosedPayment {
        network,
        asset,
        amount,
        salt,
        commitment: *commitment,
    }))
}

/// Fast-path scan of a `MCPM2` envelope using the wallet's viewing secret key.
///
/// **Unverified opening:** this does NOT check that the decrypted
/// `(amount, salt)` opens `commitment` (that needs the recipient pk_hash).
/// Wallet code must not credit funds from this result; use
/// [`scan_envelope_v2_verified`] instead.
pub fn scan_envelope_v2(
    view_sk: &[u8; 32],
    recipient_vpk: &[u8; 32],
    envelope: &[u8],
    commitment: &[u8; 32],
) -> Result<Option<DisclosedPayment>, String> {
    if envelope.len() != ENVELOPE_V2_LEN
        || envelope[0..4] != ENVELOPE_V2_MAGIC
        || envelope[4] != ENVELOPE_V2_VERSION
    {
        return Ok(None);
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&envelope[7..39]);
    let mut shared_raw = x25519(view_sk, &eph_pk);
    if shared_raw.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let shared = SecretBytes::new(shared_raw);
    zeroize_bytes(&mut shared_raw);

    let expected_tag = derive_view_tag(shared.as_bytes());
    if envelope[5] != expected_tag[0] || envelope[6] != expected_tag[1] {
        return Ok(None);
    }

    decrypt_with_shared_secret(shared.as_bytes(), recipient_vpk, envelope, commitment)
}

/// Wallet-side scanner: performs [`scan_envelope_v2`] AND cryptographically verifies that
/// the decrypted `(network, asset, amount, recipient_pk_hash, salt)` opens the on-chain
/// Poseidon2 `commitment`.
pub fn scan_envelope_v2_verified(
    view_sk: &[u8; 32],
    recipient_vpk: &[u8; 32],
    recipient_pk_hash: &StarkDigest,
    envelope: &[u8],
    commitment: &[u8; 32],
) -> Result<Option<DisclosedPayment>, String> {
    let Some(payment) = scan_envelope_v2(view_sk, recipient_vpk, envelope, commitment)? else {
        return Ok(None);
    };
    let recomputed = OutputNoteWitness {
        amount: payment.amount,
        pk_hash: *recipient_pk_hash,
        salt: payment.salt,
    }
    .commitment(payment.network, payment.asset)
    .to_bytes();
    if !ct_eq_bytes(&recomputed, commitment) {
        return Ok(None);
    }
    Ok(Some(payment))
}

/// Verify a per-transaction selective disclosure key ([`TxViewKey`]) against an on-chain
/// `MCPM2` envelope, `on_chain_commitment`, and `expected_recipient_pk_hash`.
pub fn verify_tx_view_key(
    envelope: &[u8],
    tvk: &TxViewKey,
    on_chain_commitment: &[u8; 32],
    expected_recipient_pk_hash: &StarkDigest,
) -> Result<DisclosedPayment, String> {
    if on_chain_commitment != &tvk.commitment {
        return Err("TxViewKey commitment does not match on-chain commitment".into());
    }
    let payment = decrypt_with_shared_secret(
        tvk.shared_secret.as_bytes(),
        &tvk.recipient_vpk,
        envelope,
        on_chain_commitment,
    )?
    .ok_or_else(|| "TxViewKey failed to authenticate envelope".to_string())?;

    let recomputed = OutputNoteWitness {
        amount: payment.amount,
        pk_hash: *expected_recipient_pk_hash,
        salt: payment.salt,
    }
    .commitment(payment.network, payment.asset)
    .to_bytes();

    if !ct_eq_bytes(&recomputed, on_chain_commitment) {
        return Err("disclosed payment does not open the on-chain note commitment".into());
    }
    Ok(payment)
}

// ============================================================================
// Zero-Fee Micro-PoW Solver & Auto-Split Note Hygiene Planner
// ============================================================================

/// Compute the 32-byte micro-PoW hash for `(network_tag, transfer_digest, nonce)`.
pub fn pow_hash(network_tag: u8, transfer_digest: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut pre = Vec::with_capacity(ZERO_FEE_POW_DOMAIN.len() + 1 + 32 + 8);
    pre.extend_from_slice(ZERO_FEE_POW_DOMAIN);
    pre.push(network_tag);
    pre.extend_from_slice(transfer_digest);
    pre.extend_from_slice(&nonce.to_le_bytes());
    sha256(&pre)
}

/// Count leading zero bits in a 32-byte digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &b in digest {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Verify that `nonce` satisfies at least `difficulty_bits` leading zero bits.
pub fn verify_pow(
    network_tag: u8,
    transfer_digest: &[u8; 32],
    nonce: u64,
    difficulty_bits: u8,
) -> bool {
    if difficulty_bits == 0 {
        return true;
    }
    if difficulty_bits > MAX_POW_DIFFICULTY_BITS {
        return false;
    }
    let h = pow_hash(network_tag, transfer_digest, nonce);
    leading_zero_bits(&h) >= u32::from(difficulty_bits)
}

/// Solve a client-side micro-PoW nonce for a zero-fee transfer.
pub fn solve_pow(
    network_tag: u8,
    transfer_digest: &[u8; 32],
    difficulty_bits: u8,
    max_attempts: u64,
) -> Option<u64> {
    if difficulty_bits == 0 {
        return Some(0);
    }
    if difficulty_bits > MAX_POW_DIFFICULTY_BITS {
        return None;
    }
    for nonce in 0..max_attempts {
        let h = pow_hash(network_tag, transfer_digest, nonce);
        if leading_zero_bits(&h) >= u32::from(difficulty_bits) {
            return Some(nonce);
        }
    }
    None
}

/// Recommendation produced by [`plan_zero_fee_auto_split`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoSplitPlan {
    pub source_note_index: usize,
    pub split_outputs: [u64; 2],
}

/// Decide whether the wallet should perform a zero-fee background self-split so the user
/// always has at least `target_ready_notes` spendable notes ready.
pub fn plan_zero_fee_auto_split(
    spendable_note_amounts: &[u64],
    target_ready_notes: usize,
    min_note_amount: u64,
) -> Option<AutoSplitPlan> {
    if target_ready_notes <= 1 || spendable_note_amounts.len() >= target_ready_notes {
        return None;
    }
    let min_split_total = min_note_amount.max(1).checked_mul(2)?;
    let (idx, &largest) = spendable_note_amounts
        .iter()
        .enumerate()
        .max_by_key(|(_, &amt)| amt)?;
    if largest < min_split_total {
        return None;
    }
    let half = largest / 2;
    let rem = largest - half;
    Some(AutoSplitPlan {
        source_note_index: idx,
        split_outputs: [half, rem],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcpm2_roundtrip_verified_and_tvk() {
        let mut sk = [0u8; 32];
        fill_os_random(&mut sk);
        let vpk = x25519_base(&sk);
        let pk_hash = StarkDigest([11, 22, 33, 44, 55, 66, 77, 88]);
        let salt = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
        let note = OutputNoteWitness {
            amount: 42_000_000,
            pk_hash,
            salt,
        };
        let cm = note.commitment(LedgerNetwork::Signet, 1).to_bytes();

        let (env, tvk) =
            encrypt_envelope_v2(LedgerNetwork::Signet, &vpk, 1, 42_000_000, &salt, &cm).unwrap();
        assert_eq!(env.len(), ENVELOPE_V2_LEN);

        let opened = scan_envelope_v2_verified(&sk, &vpk, &pk_hash, &env, &cm)
            .unwrap()
            .expect("verified scan should succeed");
        assert_eq!(opened.amount, 42_000_000);
        assert_eq!(opened.asset, 1);
        assert_eq!(opened.network, LedgerNetwork::Signet);

        let wrong_pk = StarkDigest([99, 22, 33, 44, 55, 66, 77, 88]);
        assert!(scan_envelope_v2_verified(&sk, &vpk, &wrong_pk, &env, &cm)
            .unwrap()
            .is_none());

        let disclosed = verify_tx_view_key(&env, &tvk, &cm, &pk_hash).unwrap();
        assert_eq!(disclosed, opened);
        assert!(verify_tx_view_key(&env, &tvk, &cm, &wrong_pk).is_err());
    }

    #[test]
    fn pow_and_auto_split_behave_deterministically() {
        let digest = [0xABu8; 32];
        let nonce = solve_pow(LedgerNetwork::Signet.tag_byte(), &digest, 8, 1_000_000)
            .expect("8-bit PoW solves quickly");
        assert!(verify_pow(LedgerNetwork::Signet.tag_byte(), &digest, nonce, 8));

        let plan = plan_zero_fee_auto_split(&[100_000_000], 4, 1_000_000).unwrap();
        assert_eq!(plan.source_note_index, 0);
        assert_eq!(plan.split_outputs, [50_000_000, 50_000_000]);
    }
}
