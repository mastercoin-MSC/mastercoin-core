//! SLH-DSA-SHA2-128s (NIST FIPS 205) — foundation layer for job
//! 20261214-2139 (#271 Wave 1, slice 4 part 1).
//!
//! This module currently carries ONLY the pieces that are unambiguous
//! without the official KAT vectors in hand:
//!   * the FIPS 205 Table 2 parameter set for SLH-DSA-SHA2-128s, with the
//!     derived WOTS+ lengths and key/signature sizes, and
//!   * MGF1-SHA256 (FIPS 205 §10.2 H_msg building block), cross-checked
//!     against an independent Python/hashlib implementation.
//!
//! Slice 4b part 1 adds ADRS (section 4.2) and the SHA-256 tweakable
//! hashes F/H/T_l/PRF (section 11.2), cross-checked against Python
//! hashlib. Slice 4b part 2 adds PRF_msg/H_msg (section 11.2 HMAC/MGF1
//! composition), likewise cross-checked against Python hmac/hashlib.
//! NOT yet implemented: WOTS+, FORS, XMSS, the hypertree, and
//! keygen/sign/verify. McqrScheme::SlhDsaSha2_128s (0x02) must NOT be
//! made the default scheme until sign/verify passes those KATs.

use crate::hash::{hmac_sha256, sha256};

/// Security parameter (output length of the hash functions), bytes.
pub const SLH_N: usize = 16;
/// Total hypertree height.
pub const SLH_H: u32 = 63;
/// Number of hypertree layers.
pub const SLH_D: u32 = 7;
/// Height of each XMSS tree (h = d * h').
pub const SLH_H_PRIME: u32 = 9;
/// FORS tree height.
pub const SLH_A: u32 = 12;
/// Number of FORS trees.
pub const SLH_K: u32 = 14;
/// log2 of the WOTS+ Winternitz parameter (w = 16).
pub const SLH_LG_W: u32 = 4;
/// Winternitz parameter.
pub const SLH_W: u32 = 16;

/// WOTS+ len1 = ceil(8n / lg_w) = 32.
pub const SLH_LEN1: usize = 32;
/// WOTS+ len2 = floor(log_w(len1 * (w - 1)) / lg_w) + 1 = 3.
pub const SLH_LEN2: usize = 3;
/// Total WOTS+ chain count (len = len1 + len2).
pub const SLH_LEN: usize = SLH_LEN1 + SLH_LEN2;
/// Length of the message digest md consumed by FORS + hypertree, bytes
/// (FIPS 205 Table 2, m = 30): ceil(k*a / 8) + ceil((h - h') / 8)
/// + ceil(h' / 8) = ceil(168/8) + ceil(54/8) + ceil(9/8) = 21 + 7 + 2.
pub const SLH_M: usize = 30;
/// Public key size: 2n = 32 bytes (PK.seed || PK.root).
pub const SLH_PK_BYTES: usize = 2 * SLH_N;
/// Secret key size: 4n = 64 bytes.
pub const SLH_SK_BYTES: usize = 4 * SLH_N;
/// Signature size per FIPS 205 Table 2: 7,856 bytes
/// (= n + k*(1+a)*n + d*(len + h')*n = 16 + 2912 + 4928).
pub const SLH_SIG_BYTES: usize =
    SLH_N + (SLH_K as usize * (1 + SLH_A as usize) * SLH_N)
        + (SLH_D as usize * (SLH_LEN + SLH_H_PRIME as usize) * SLH_N);

/// MGF1 with SHA-256 (RFC 8017 §B.2.1), as used by SLH-DSA's H_msg.
/// `out_len` may exceed the 32-byte hash length; counters are u32 BE.
pub fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut block = Vec::with_capacity(seed.len() + 4);
        block.extend_from_slice(seed);
        block.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sha256(&block));
        counter += 1;
    }
    out.truncate(out_len);
    out
}


/// FIPS 205 section 4.2 address (ADRS): a 32-byte value identifying the
/// exact position of an address-dependent hash call. Layout (all words
/// big-endian): bytes 0..4 layer address, 4..16 tree address (96 bits),
/// 16..20 type, 20..24 keypair address, 24..28 chain address / tree
/// height, 28..32 hash address / tree index (meanings of the last two
/// words depend on the type).
pub mod adrs_type {
    pub const WOTS_HASH: u32 = 0;
    pub const WOTS_PK: u32 = 1;
    pub const TREE: u32 = 2;
    pub const FORS_TREE: u32 = 3;
    pub const FORS_ROOTS: u32 = 4;
    pub const WOTS_PRF: u32 = 5;
    pub const FORS_PRF: u32 = 6;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs(pub [u8; 32]);

impl Adrs {
    pub fn new() -> Self { Adrs([0u8; 32]) }
    fn set_word(&mut self, off: usize, v: u32) { self.0[off..off + 4].copy_from_slice(&v.to_be_bytes()); }
    fn word(&self, off: usize) -> u32 { u32::from_be_bytes(self.0[off..off + 4].try_into().unwrap()) }
    pub fn set_layer(&mut self, v: u32) { self.set_word(0, v); }
    pub fn layer(&self) -> u32 { self.word(0) }
    /// Tree address is 96 bits; values are taken modulo 2^96.
    pub fn set_tree(&mut self, v: u128) { self.0[4..16].copy_from_slice(&v.to_be_bytes()[4..16]); }
    pub fn tree(&self) -> u128 { let mut b = [0u8; 16]; b[4..16].copy_from_slice(&self.0[4..16]); u128::from_be_bytes(b) }
    /// Setting the type zeroes the three type-dependent words, as
    /// FIPS 205 section 4.2 requires of setTypeAddress.
    pub fn set_type(&mut self, v: u32) { self.set_word(16, v); self.0[20..32].copy_from_slice(&[0u8; 12]); }
    pub fn adrs_type(&self) -> u32 { self.word(16) }
    pub fn set_keypair(&mut self, v: u32) { self.set_word(20, v); }
    pub fn keypair(&self) -> u32 { self.word(20) }
    pub fn set_chain(&mut self, v: u32) { self.set_word(24, v); }
    pub fn set_tree_height(&mut self, v: u32) { self.set_word(24, v); }
    pub fn chain(&self) -> u32 { self.word(24) }
    pub fn set_hash(&mut self, v: u32) { self.set_word(28, v); }
    pub fn set_tree_index(&mut self, v: u32) { self.set_word(28, v); }
    pub fn hash_addr(&self) -> u32 { self.word(28) }
    pub fn to_bytes(&self) -> [u8; 32] { self.0 }
    /// Compressed ADRS (FIPS 205 section 11.2, SHA2 sets): 22 bytes =
    /// ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32].
    pub fn compressed(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = self.0[3];
        out[1..9].copy_from_slice(&self.0[8..16]);
        out[9] = self.0[19];
        out[10..22].copy_from_slice(&self.0[20..32]);
        out
    }
}

/// Shared prefix for the SHA-256 tweakable hashes at n = 16:
/// PK.seed || toByte(0, 64 - n) || ADRS^c (one full 64-byte block).
fn sha256_prefix(pk_seed: &[u8; SLH_N], adrs: &Adrs) -> Vec<u8> {
    let mut v = Vec::with_capacity(64 + 22);
    v.extend_from_slice(pk_seed);
    v.extend_from_slice(&[0u8; 64 - SLH_N]);
    v.extend_from_slice(&adrs.compressed());
    v
}

fn trunc16(digest: [u8; 32]) -> [u8; SLH_N] { digest[..SLH_N].try_into().unwrap() }

/// F (FIPS 205 section 11.2): Trunc_n(SHA-256(prefix || M1)), M1 is n bytes.
pub fn hash_f(pk_seed: &[u8; SLH_N], adrs: &Adrs, m1: &[u8; SLH_N]) -> [u8; SLH_N] {
    let mut v = sha256_prefix(pk_seed, adrs);
    v.extend_from_slice(m1);
    trunc16(sha256(&v))
}

/// H (FIPS 205 section 11.2): Trunc_n(SHA-256(prefix || M1 || M2)).
pub fn hash_h(pk_seed: &[u8; SLH_N], adrs: &Adrs, m1: &[u8; SLH_N], m2: &[u8; SLH_N]) -> [u8; SLH_N] {
    let mut v = sha256_prefix(pk_seed, adrs);
    v.extend_from_slice(m1);
    v.extend_from_slice(m2);
    trunc16(sha256(&v))
}

/// T_l (FIPS 205 section 11.2): Trunc_n(SHA-256(prefix || M)), M is l*n bytes.
pub fn hash_t(pk_seed: &[u8; SLH_N], adrs: &Adrs, m: &[u8]) -> [u8; SLH_N] {
    assert!(m.len() % SLH_N == 0 && !m.is_empty());
    let mut v = sha256_prefix(pk_seed, adrs);
    v.extend_from_slice(m);
    trunc16(sha256(&v))
}

/// PRF (FIPS 205 section 11.2): Trunc_n(SHA-256(prefix || SK.seed)).
pub fn prf(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], adrs: &Adrs) -> [u8; SLH_N] {
    let mut v = sha256_prefix(pk_seed, adrs);
    v.extend_from_slice(sk_seed);
    trunc16(sha256(&v))
}

/// PRF_msg (FIPS 205 section 11.2, SHA2 instantiation):
/// Trunc_n(HMAC-SHA-256(key = SK.prf, data = opt_rand || M)).
/// `opt_rand` is n bytes in the deterministic and hedged variants
/// alike (opt_rand = PK.seed for the deterministic variant).
pub fn prf_msg(sk_prf: &[u8; SLH_N], opt_rand: &[u8], msg: &[u8]) -> [u8; SLH_N] {
    let mut data = Vec::with_capacity(opt_rand.len() + msg.len());
    data.extend_from_slice(opt_rand);
    data.extend_from_slice(msg);
    trunc16(hmac_sha256(sk_prf, &data))
}

/// H_msg (FIPS 205 section 11.2, SHA2 instantiation): the m-byte
/// message digest consumed by FORS and the hypertree.
/// H_msg(R, PK.seed, PK.root, M) =
///   MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
pub fn hash_msg(r: &[u8; SLH_N], pk_seed: &[u8; SLH_N], pk_root: &[u8; SLH_N], msg: &[u8]) -> Vec<u8> {
    let mut inner_in = Vec::with_capacity(3 * SLH_N + msg.len());
    inner_in.extend_from_slice(r);
    inner_in.extend_from_slice(pk_seed);
    inner_in.extend_from_slice(pk_root);
    inner_in.extend_from_slice(msg);
    let inner = sha256(&inner_in);
    let mut seed = Vec::with_capacity(2 * SLH_N + 32);
    seed.extend_from_slice(r);
    seed.extend_from_slice(pk_seed);
    seed.extend_from_slice(&inner);
    mgf1_sha256(&seed, SLH_M)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode as encode_hex;

    #[test]
    fn param_sizes_match_fips205_table2() {
        assert_eq!(SLH_N, 16);
        assert_eq!(SLH_H, 63);
        assert_eq!(SLH_D * SLH_H_PRIME, SLH_H);
        assert_eq!(SLH_LEN, 35);
        assert_eq!(SLH_PK_BYTES, 32);
        assert_eq!(SLH_SK_BYTES, 64);
        assert_eq!(SLH_SIG_BYTES, 7856);
        assert_eq!(SLH_M, 30);
    }

    #[test]
    fn mgf1_sha256_matches_independent_python_hashlib() {
        // Generated with Python hashlib (independent implementation):
        // mgf1(bytes(range(16)), 32) and mgf1(b"mastercoin-slhdsa", 48).
        let seed: Vec<u8> = (0u8..16).collect();
        assert_eq!(
            encode_hex(&mgf1_sha256(&seed, 32)),
            "855d3b82555ea5b90c7f50936e97413aaf21d250473a02e769bca0ef283669a2"
        );
        assert_eq!(
            encode_hex(&mgf1_sha256(b"mastercoin-slhdsa", 48)),
            "8fd8621015630bf5c16cf3a7960f986352e76f85e224b3bcdd8fab7a7161be99\
             77edbbfee813cb2729673f8e700f1da7"
        );
    }

    #[test]
    fn mgf1_sha256_prefix_property() {
        // A longer mask extends a shorter one (counter order is stable).
        let short = mgf1_sha256(b"seed", 32);
        let long = mgf1_sha256(b"seed", 64);
        assert_eq!(&long[..32], &short[..]);
        assert_eq!(mgf1_sha256(b"seed", 0).len(), 0);
    }

    #[test]
    fn adrs_layout_and_compression_match_fips205() {
        let mut a = Adrs::new();
        a.set_layer(0);
        a.set_tree(0);
        a.set_type(adrs_type::WOTS_HASH);
        a.set_keypair(7);
        a.set_chain(12);
        a.set_hash(5);
        assert_eq!(encode_hex(&a.to_bytes()), "0000000000000000000000000000000000000000000000070000000c00000005");
        assert_eq!(encode_hex(&a.compressed()), "00000000000000000000000000070000000c00000005");
        let mut b = Adrs::new();
        b.set_layer(6);
        b.set_tree(12345);
        b.set_type(adrs_type::TREE);
        b.set_tree_height(9);
        b.set_tree_index(77);
        assert_eq!(encode_hex(&b.to_bytes()), "000000060000000000000000000030390000000200000000000000090000004d");
        assert_eq!(encode_hex(&b.compressed()), "0600000000000030390200000000000000090000004d");
        // set_type clears the type-dependent words (FIPS 205 setTypeAddress).
        b.set_type(adrs_type::FORS_TREE);
        assert_eq!(b.chain(), 0);
        assert_eq!(b.hash_addr(), 0);
    }

    #[test]
    fn sha256_tweakable_hashes_match_python_hashlib() {
        // Vectors generated independently with Python hashlib using the
        // FIPS 205 section 11.2 formulas at n = 16 (prefix = PK.seed ||
        // 48 zero bytes || ADRS^c). PK.seed = 0..16, SK.seed = 16..32,
        // ADRS = layer 0, tree 0, WOTS_HASH, keypair 7, chain 12, hash 5.
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let sk: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let mut a = Adrs::new();
        a.set_type(adrs_type::WOTS_HASH);
        a.set_keypair(7);
        a.set_chain(12);
        a.set_hash(5);
        assert_eq!(encode_hex(&hash_f(&pk, &a, &[0xaa; SLH_N])), "084ce9456062dee61f2eab54a16cedf7");
        assert_eq!(encode_hex(&prf(&pk, &sk, &a)), "d1f5087297d96524dbbea565dde35a63");
        assert_eq!(encode_hex(&hash_h(&pk, &a, &[0x11; SLH_N], &[0x22; SLH_N])), "e6e840fb969acec93dce3d0b2808e5d7");
        let mut m = Vec::new();
        m.extend_from_slice(&[0x01; SLH_N]);
        m.extend_from_slice(&[0x02; SLH_N]);
        m.extend_from_slice(&[0x03; SLH_N]);
        assert_eq!(encode_hex(&hash_t(&pk, &a, &m)), "d62ba5dcd5d0a37d7c5a5be68d674efd");
    }

    #[test]
    fn prf_msg_and_h_msg_match_python_hmac_hashlib() {
        // Vectors generated independently with Python hmac/hashlib using
        // the FIPS 205 section 11.2 formulas at n = 16, m = 30:
        // SK.prf = 16..32, opt_rand = 32..48, R = 0..16,
        // PK.seed = 16..32, PK.root = 32..48,
        // M = b"mastercoin slhdsa test message".
        let sk_prf: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let opt_rand: [u8; SLH_N] = core::array::from_fn(|i| 32 + i as u8);
        let msg = b"mastercoin slhdsa test message";
        assert_eq!(encode_hex(&prf_msg(&sk_prf, &opt_rand, msg)), "23f146593345c9a5a5db9365dfc84f37");
        let r: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let pk_seed: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let pk_root: [u8; SLH_N] = core::array::from_fn(|i| 32 + i as u8);
        let digest = hash_msg(&r, &pk_seed, &pk_root, msg);
        assert_eq!(digest.len(), SLH_M);
        assert_eq!(encode_hex(&digest), "61ce033a4b33d06c5a7c56897b731fe7fef2520752308858ea35f2043518");
        assert_eq!(
            encode_hex(&hash_msg(&r, &pk_seed, &pk_root, b"")),
            "9bcc2f2fb64510c60a6a4643f94d6978e15040d8b3f9c9e564abeab85587"
        );
    }
}
