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
//! Slice 4b part 3 adds WOTS+ (section 5: chain, pkGen, sign,
//! pkFromSig, with the base-2^b message + checksum digits), cross-
//! checked against an independent Python/hashlib implementation.
//! Slice 4b part 4 adds FORS (section 6: skGen, sign, pkFromSig and
//! pkGen over k = 14 trees of height a = 12), likewise cross-checked.
//! Slice 4b part 5 adds XMSS (section 7: node, sign, pkFromSig over
//! a tree of height 9), likewise cross-checked. Later slices add the
//! hypertree (section 8) and SLH-DSA keygen/sign/verify (section 9,
//! internal deterministic forms), roundtrip- and tamper-tested with
//! the hypertree root pinned to the section 8 cross-check value.
//! The full construction is verified against the official NIST ACVP
//! FIPS 205 known-answer vectors for SLH-DSA-SHA2-128s (keyGen,
//! sigGen internal deterministic + hedged, sigGen external pure, and
//! sigVer pass/fail — see `acvp_tests` at the end of this file), so
//! McqrScheme::SlhDsaSha2_128s (0x02) is the default MCQR / WoT
//! signing scheme (job 20261214-2139 step 2).

use crate::error::WireError;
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

/// Build a WOTS+ ADRS from a base address: set the type (which zeroes
/// the type-dependent words, per FIPS 205 section 4.2), then restore
/// the keypair address and set the chain address. Layer and tree are
/// inherited from `base`.
fn wots_adrs(base: &Adrs, adrs_typ: u32, chain: u32) -> Adrs {
    let kp = base.keypair();
    let mut a = *base;
    a.set_type(adrs_typ);
    a.set_keypair(kp);
    a.set_chain(chain);
    a
}

/// The WOTS+ secret chain element for chain `i` (FIPS 205 section 5,
/// steps shared by wots_pkGen and wots_sign): PRF under a WOTS_PRF
/// address with hash address 0.
fn wots_sk(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], base: &Adrs, i: u32) -> [u8; SLH_N] {
    let a = wots_adrs(base, adrs_type::WOTS_PRF, i);
    prf(pk_seed, sk_seed, &a)
}

/// chain(X, s, e, PK.seed, ADRS) (FIPS 205 Algorithm 4): apply F `e`
/// times starting at hash address `s`. Returns X unchanged when
/// e == 0. Panics if s + e exceeds w - 1, as the algorithm requires.
pub fn wots_chain(
    pk_seed: &[u8; SLH_N],
    base: &Adrs,
    chain_idx: u32,
    x: &[u8; SLH_N],
    s: u32,
    e: u32,
) -> [u8; SLH_N] {
    assert!(s + e <= SLH_W - 1, "chain range exceeds w - 1");
    let mut tmp = *x;
    let mut a = wots_adrs(base, adrs_type::WOTS_HASH, chain_idx);
    for j in s..s + e {
        a.set_hash(j);
        tmp = hash_f(pk_seed, &a, &tmp);
    }
    tmp
}

/// Message + checksum digits for WOTS+ (FIPS 205 Algorithm 6 steps
/// 4-11): the n-byte message as len1 base-w digits (most-significant
/// nibble first, lg_w = 4), followed by the len2 checksum digits.
/// csum = sum(w - 1 - msg[i]); the checksum is shifted left by
/// 8 - ((len2 * lg_w) mod 8) = 4 bits before its base-w encoding.
pub fn wots_msg_digits(msg: &[u8; SLH_N]) -> [u8; SLH_LEN] {
    let mut out = [0u8; SLH_LEN];
    for (i, byte) in msg.iter().enumerate() {
        out[2 * i] = byte >> 4;
        out[2 * i + 1] = byte & 0x0f;
    }
    let csum: u32 = out[..SLH_LEN1]
        .iter()
        .map(|&d| (SLH_W - 1) - d as u32)
        .sum();
    let shifted = csum << 4;
    let bytes = shifted.to_be_bytes();
    // base_2b over the 2-byte big-endian checksum encoding, len2 digits.
    let nibbles = [bytes[2] >> 4, bytes[2] & 0x0f, bytes[3] >> 4];
    out[SLH_LEN1..].copy_from_slice(&nibbles);
    out
}

/// Compress the len WOTS+ chain tops into the WOTS+ public key with
/// T_len under a WOTS_PK address (shared by wots_pkgen / pkFromSig).
fn wots_pk_from_tops(pk_seed: &[u8; SLH_N], base: &Adrs, tops: &[[u8; SLH_N]]) -> [u8; SLH_N] {
    let a = wots_adrs(base, adrs_type::WOTS_PK, 0);
    let mut m = Vec::with_capacity(SLH_LEN * SLH_N);
    for t in tops {
        m.extend_from_slice(t);
    }
    hash_t(pk_seed, &a, &m)
}

/// wots_pkGen (FIPS 205 Algorithm 5): the WOTS+ public key for the
/// keypair address carried by `base` (layer/tree/keypair).
pub fn wots_pkgen(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], base: &Adrs) -> [u8; SLH_N] {
    let mut tops = [[0u8; SLH_N]; SLH_LEN];
    for i in 0..SLH_LEN {
        let sk = wots_sk(pk_seed, sk_seed, base, i as u32);
        tops[i] = wots_chain(pk_seed, base, i as u32, &sk, 0, SLH_W - 1);
    }
    wots_pk_from_tops(pk_seed, base, &tops)
}

/// wots_sign (FIPS 205 Algorithm 6): len * n bytes of signature.
pub fn wots_sign(
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    base: &Adrs,
) -> Vec<u8> {
    let digits = wots_msg_digits(msg);
    let mut sig = Vec::with_capacity(SLH_LEN * SLH_N);
    for i in 0..SLH_LEN {
        let sk = wots_sk(pk_seed, sk_seed, base, i as u32);
        let v = wots_chain(pk_seed, base, i as u32, &sk, 0, digits[i] as u32);
        sig.extend_from_slice(&v);
    }
    sig
}

/// wots_pkFromSig (FIPS 205 Algorithm 7): recover the WOTS+ public
/// key from a signature. Returns None if `sig` is not len * n bytes.
pub fn wots_pk_from_sig(
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    base: &Adrs,
) -> Option<[u8; SLH_N]> {
    if sig.len() != SLH_LEN * SLH_N {
        return None;
    }
    let digits = wots_msg_digits(msg);
    let mut tops = [[0u8; SLH_N]; SLH_LEN];
    for i in 0..SLH_LEN {
        let chunk: [u8; SLH_N] = sig[i * SLH_N..(i + 1) * SLH_N].try_into().unwrap();
        tops[i] = wots_chain(
            pk_seed,
            base,
            i as u32,
            &chunk,
            digits[i] as u32,
            (SLH_W - 1) - digits[i] as u32,
        );
    }
    Some(wots_pk_from_tops(pk_seed, base, &tops))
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

    #[test]
    fn wots_chain_and_digits_match_python_hashlib() {
        // Vectors generated independently with Python hashlib using the
        // FIPS 205 section 5 + 11.2 formulas: PK.seed = 0..16,
        // keypair 7, chain 12, X = 0xaa * 16.
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let mut base = Adrs::new();
        base.set_keypair(7);
        assert_eq!(
            encode_hex(&wots_chain(&pk, &base, 12, &[0xaa; SLH_N], 0, 15)),
            "0a4ddbe79d75de3d4de63374313a808a"
        );
        assert_eq!(
            encode_hex(&wots_chain(&pk, &base, 12, &[0xaa; SLH_N], 3, 5)),
            "d0f8380ccd6ef427b50d945500d97213"
        );
        // e == 0 is the identity (Algorithm 4 step 1).
        assert_eq!(wots_chain(&pk, &base, 12, &[0xaa; SLH_N], 9, 0), [0xaa; SLH_N]);
        // Digits for M = 0..16: nibbles (0, i) for i in 0..16, then the
        // checksum csum = 480 - 120 = 360, shifted <<4 = 0x1680, whose
        // first three nibbles are 1, 6, 8.
        let msg: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let digits = wots_msg_digits(&msg);
        assert_eq!(&digits[..4], &[0, 0, 0, 1]);
        assert_eq!(&digits[SLH_LEN1..], &[1, 6, 8]);
    }

    #[test]
    fn wots_pkgen_sign_pkfromsig_match_python_hashlib() {
        // PK.seed = 0..16, SK.seed = 16..32, keypair 7, M = 0..16.
        // Expected values from the independent Python implementation.
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let sk: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let msg: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let mut base = Adrs::new();
        base.set_keypair(7);
        let wots_pk = wots_pkgen(&pk, &sk, &base);
        assert_eq!(encode_hex(&wots_pk), "b189cab70b18eb6d54d2a2575dc4c20a");
        let sig = wots_sign(&msg, &pk, &sk, &base);
        assert_eq!(sig.len(), SLH_LEN * SLH_N);
        assert_eq!(
            encode_hex(&sig[..48]),
            "2575ef89ebb28b103619456e78470fa2e33f3aaa2d04e61435ca8cb5852e1e87\
             8393d9739c05f0f19a4ceea9f226f968"
        );
        assert_eq!(encode_hex(&sig[sig.len() - 16..]), "f924c37f0f713c221e796ab311884c2e");
        // pkFromSig recovers exactly the pkGen public key, and rejects
        // a wrong-length signature and a different message.
        assert_eq!(wots_pk_from_sig(&sig, &msg, &pk, &base), Some(wots_pk));
        assert_eq!(wots_pk_from_sig(&sig[..32], &msg, &pk, &base), None);
        let other: [u8; SLH_N] = core::array::from_fn(|i| 32 + i as u8);
        assert_ne!(wots_pk_from_sig(&sig, &other, &pk, &base), Some(wots_pk));
    }
}

/// Build a FORS ADRS from a base address: set the type (zeroing the
/// type-dependent words), then restore the keypair address. Layer and
/// tree are inherited from `base` (same pattern as `wots_adrs`, but
/// FORS types carry no chain address at this step).
fn fors_adrs(base: &Adrs, adrs_typ: u32) -> Adrs {
    let kp = base.keypair();
    let mut a = *base;
    a.set_type(adrs_typ);
    a.set_keypair(kp);
    a
}

/// fors_skGen (FIPS 205 Algorithm 8's secret generation, section 6):
/// PRF under a FORS_PRF address whose tree index is the GLOBAL leaf
/// index (tree * 2^a + leaf within tree).
pub fn fors_sk_gen(
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    base: &Adrs,
    idx: u32,
) -> [u8; SLH_N] {
    let mut a = fors_adrs(base, adrs_type::FORS_PRF);
    a.set_tree_index(idx);
    prf(pk_seed, sk_seed, &a)
}

/// Root of the FORS subtree of tree `t` covering local leaves
/// [first, first + 2^height) (the recursive node of FIPS 205
/// section 6): a leaf is F over its generated secret under a
/// FORS_TREE address (height 0, global tree index); an internal node
/// is H over its children under a FORS_TREE address with tree height
/// `height` and tree index t * 2^(a - height) + (first >> height).
fn fors_subtree_root(
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    base: &Adrs,
    t: u32,
    first: u32,
    height: u32,
) -> [u8; SLH_N] {
    if height == 0 {
        let global = t * (1 << SLH_A) + first;
        let sk = fors_sk_gen(pk_seed, sk_seed, base, global);
        let mut a = fors_adrs(base, adrs_type::FORS_TREE);
        a.set_tree_height(0);
        a.set_tree_index(global);
        return hash_f(pk_seed, &a, &sk);
    }
    let left = fors_subtree_root(pk_seed, sk_seed, base, t, first, height - 1);
    let right = fors_subtree_root(
        pk_seed,
        sk_seed,
        base,
        t,
        first + (1 << (height - 1)),
        height - 1,
    );
    let mut a = fors_adrs(base, adrs_type::FORS_TREE);
    a.set_tree_height(height);
    a.set_tree_index(t * (1 << (SLH_A - height)) + (first >> height));
    hash_h(pk_seed, &a, &left, &right)
}

/// The k FORS leaf indices from the message digest (FIPS 205
/// section 6): the first k*a bits of `md`, most-significant bit
/// first, split into k chunks of a bits each.
pub fn fors_msg_indices(md: &[u8]) -> [u32; SLH_K as usize] {
    assert!(md.len() * 8 >= (SLH_K * SLH_A) as usize);
    let mut out = [0u32; SLH_K as usize];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut v: u32 = 0;
        for j in 0..SLH_A {
            let p = i * SLH_A as usize + j as usize;
            let bit = (md[p / 8] >> (7 - (p % 8))) & 1;
            v = (v << 1) | bit as u32;
        }
        *slot = v;
    }
    out
}

/// fors_sign (FIPS 205 Algorithm 8): k * (1 + a) * n bytes — for each
/// tree, the leaf secret for the md-selected leaf followed by the a
/// authentication-path nodes (subtree roots of the sibling subtrees,
/// bottom-up).
pub fn fors_sign(
    md: &[u8],
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    base: &Adrs,
) -> Vec<u8> {
    let idxs = fors_msg_indices(md);
    let mut sig = Vec::with_capacity(SLH_K as usize * (1 + SLH_A as usize) * SLH_N);
    for t in 0..SLH_K {
        let idx = idxs[t as usize];
        sig.extend_from_slice(&fors_sk_gen(
            pk_seed,
            sk_seed,
            base,
            t * (1 << SLH_A) + idx,
        ));
        for j in 0..SLH_A {
            let sib_first = ((idx >> (j + 1)) << (j + 1)) + ((1 - ((idx >> j) & 1)) << j);
            sig.extend_from_slice(&fors_subtree_root(
                pk_seed, sk_seed, base, t, sib_first, j,
            ));
        }
    }
    sig
}

/// Compress the k FORS tree roots into the FORS public key with
/// T_k under a FORS_ROOTS address (shared by fors_pkgen / pkFromSig).
fn fors_pk_from_roots(pk_seed: &[u8; SLH_N], base: &Adrs, roots: &[[u8; SLH_N]]) -> [u8; SLH_N] {
    let a = fors_adrs(base, adrs_type::FORS_ROOTS);
    let mut m = Vec::with_capacity(SLH_K as usize * SLH_N);
    for r in roots {
        m.extend_from_slice(r);
    }
    hash_t(pk_seed, &a, &m)
}

/// The FORS public key for the keypair address carried by `base`:
/// the root of every one of the k trees, compressed with T_k.
pub fn fors_pkgen(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], base: &Adrs) -> [u8; SLH_N] {
    let mut roots = [[0u8; SLH_N]; SLH_K as usize];
    for t in 0..SLH_K {
        roots[t as usize] = fors_subtree_root(pk_seed, sk_seed, base, t, 0, SLH_A);
    }
    fors_pk_from_roots(pk_seed, base, &roots)
}

/// fors_pkFromSig (FIPS 205 Algorithm 9): recover the FORS public
/// key from a signature. Returns None if `sig` is not
/// k * (1 + a) * n bytes.
pub fn fors_pk_from_sig(
    sig: &[u8],
    md: &[u8],
    pk_seed: &[u8; SLH_N],
    base: &Adrs,
) -> Option<[u8; SLH_N]> {
    let per = (1 + SLH_A as usize) * SLH_N;
    if sig.len() != SLH_K as usize * per {
        return None;
    }
    let idxs = fors_msg_indices(md);
    let mut roots = [[0u8; SLH_N]; SLH_K as usize];
    for t in 0..SLH_K {
        let idx = idxs[t as usize];
        let chunk = &sig[t as usize * per..(t as usize + 1) * per];
        let sk: [u8; SLH_N] = chunk[..SLH_N].try_into().unwrap();
        let mut a = fors_adrs(base, adrs_type::FORS_TREE);
        a.set_tree_height(0);
        a.set_tree_index(t * (1 << SLH_A) + idx);
        let mut node = hash_f(pk_seed, &a, &sk);
        for j in 0..SLH_A {
            let auth: [u8; SLH_N] =
                chunk[(1 + j as usize) * SLH_N..(2 + j as usize) * SLH_N].try_into().unwrap();
            let mut ha = fors_adrs(base, adrs_type::FORS_TREE);
            ha.set_tree_height(j + 1);
            ha.set_tree_index(t * (1 << (SLH_A - j - 1)) + (idx >> (j + 1)));
            node = if (idx >> j) & 1 == 0 {
                hash_h(pk_seed, &ha, &node, &auth)
            } else {
                hash_h(pk_seed, &ha, &auth, &node)
            };
        }
        roots[t as usize] = node;
    }
    Some(fors_pk_from_roots(pk_seed, base, &roots))
}

#[cfg(test)]
mod fors_tests {
    use super::*;
    use crate::hex::encode as encode_hex;

    #[test]
    fn fors_sign_pkfromsig_match_python_hashlib() {
        // Vectors generated independently with Python hashlib using the
        // FIPS 205 section 6 + 11.2 formulas at n = 16, a = 12, k = 14:
        // PK.seed = 0..16, SK.seed = 16..32, keypair 7, md = 0..30.
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let sk: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let mut base = Adrs::new();
        base.set_keypair(7);
        let md: Vec<u8> = (0u8..30).collect();
        let idxs = fors_msg_indices(&md);
        assert_eq!(&idxs[..4], &[0, 258, 48, 1029]);
        assert_eq!(
            encode_hex(&fors_sk_gen(&pk, &sk, &base, 0)),
            "8a5a34f2c9e7e46408472a4b03ff510e"
        );
        assert_eq!(
            encode_hex(&fors_sk_gen(&pk, &sk, &base, 5 * 4096 + 1234)),
            "9a5310c1773480db3f155b209ced8fa5"
        );
        let sig = fors_sign(&md, &pk, &sk, &base);
        assert_eq!(sig.len(), SLH_K as usize * (1 + SLH_A as usize) * SLH_N);
        assert_eq!(
            encode_hex(&sig[..48]),
            "8a5a34f2c9e7e46408472a4b03ff510e1aa3c7ea8deb27752b32d33f0df474216b17ec4945a31370bff6d3360e37fe66"
        );
        assert_eq!(encode_hex(&sig[sig.len() - 16..]), "27ad49bd03fddee03d49d6779066dfb3");
        let fors_pk = fors_pkgen(&pk, &sk, &base);
        assert_eq!(encode_hex(&fors_pk), "0f74e88ea5319575231bf3d9ed7e4d39");
        // pkFromSig recovers exactly the pkGen public key for two
        // different digests, and rejects a wrong-length signature.
        assert_eq!(fors_pk_from_sig(&sig, &md, &pk, &base), Some(fors_pk));
        let md2: Vec<u8> = (30u8..60).collect();
        let sig2 = fors_sign(&md2, &pk, &sk, &base);
        assert_eq!(fors_pk_from_sig(&sig2, &md2, &pk, &base), Some(fors_pk));
        assert_eq!(fors_pk_from_sig(&sig[..32], &md, &pk, &base), None);
    }
}

/// Build a TREE ADRS from a base address (FIPS 205 section 7): set the
/// type (zeroing the type-dependent words), then set tree height and
/// tree index. Layer and tree are inherited from `base`.
fn xmss_tree_adrs(base: &Adrs, height: u32, idx: u32) -> Adrs {
    let mut a = *base;
    a.set_type(adrs_type::TREE);
    a.set_tree_height(height);
    a.set_tree_index(idx);
    a
}

/// xmss_node (FIPS 205 Algorithm 10): the root of the XMSS subtree of
/// height `height` whose leftmost leaf is leaf `idx * 2^height` —
/// equivalently the node at (height, idx) in the tree carried by
/// `base` (layer/tree). A leaf is the WOTS+ public key for keypair
/// `idx`; an internal node is H over its children under a TREE
/// address with that height and index.
pub fn xmss_node(
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    base: &Adrs,
    idx: u32,
    height: u32,
) -> [u8; SLH_N] {
    if height == 0 {
        let mut leaf = *base;
        leaf.set_keypair(idx);
        return wots_pkgen(pk_seed, sk_seed, &leaf);
    }
    let left = xmss_node(pk_seed, sk_seed, base, 2 * idx, height - 1);
    let right = xmss_node(pk_seed, sk_seed, base, 2 * idx + 1, height - 1);
    hash_h(pk_seed, &xmss_tree_adrs(base, height, idx), &left, &right)
}

/// XMSS public key: the root of the full tree of height h' (the
/// xmss_node at (h', 0)).
pub fn xmss_pkgen(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], base: &Adrs) -> [u8; SLH_N] {
    xmss_node(pk_seed, sk_seed, base, 0, SLH_H_PRIME)
}

/// xmss_sign (FIPS 205 Algorithm 11): (len + h') * n bytes =
/// the WOTS+ signature for leaf `idx` followed by the h' auth-path
/// nodes, bottom level first. Panics if idx >= 2^h'.
pub fn xmss_sign(
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    base: &Adrs,
    idx: u32,
) -> Vec<u8> {
    assert!(idx < (1 << SLH_H_PRIME), "XMSS leaf index out of range");
    let mut sig = Vec::with_capacity((SLH_LEN + SLH_H_PRIME as usize) * SLH_N);
    let mut leaf = *base;
    leaf.set_keypair(idx);
    sig.extend_from_slice(&wots_sign(msg, pk_seed, sk_seed, &leaf));
    for j in 0..SLH_H_PRIME {
        let k = (idx >> j) ^ 1;
        sig.extend_from_slice(&xmss_node(pk_seed, sk_seed, base, k, j));
    }
    sig
}

/// xmss_pkFromSig (FIPS 205 Algorithm 12): recover the XMSS root
/// from a signature. Returns None if `sig` is not (len + h') * n
/// bytes or idx >= 2^h'.
pub fn xmss_pk_from_sig(
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    base: &Adrs,
    idx: u32,
) -> Option<[u8; SLH_N]> {
    if sig.len() != (SLH_LEN + SLH_H_PRIME as usize) * SLH_N || idx >= (1 << SLH_H_PRIME) {
        return None;
    }
    let mut leaf = *base;
    leaf.set_keypair(idx);
    let mut node = wots_pk_from_sig(&sig[..SLH_LEN * SLH_N], msg, pk_seed, &leaf)?;
    for j in 0..SLH_H_PRIME {
        let auth: [u8; SLH_N] = sig[(SLH_LEN + j as usize) * SLH_N..(SLH_LEN + j as usize + 1) * SLH_N]
            .try_into()
            .unwrap();
        let a = xmss_tree_adrs(base, j + 1, idx >> (j + 1));
        node = if (idx >> j) & 1 == 0 {
            hash_h(pk_seed, &a, &node, &auth)
        } else {
            hash_h(pk_seed, &a, &auth, &node)
        };
    }
    Some(node)
}

#[cfg(test)]
mod xmss_tests {
    use super::*;
    use crate::hex::encode as encode_hex;

    #[test]
    fn xmss_sign_pkfromsig_match_python_hashlib() {
        // Vectors generated independently with Python hashlib using the
        // FIPS 205 section 7 + 11.2 formulas at n = 16, h' = 9:
        // PK.seed = 0..16, SK.seed = 16..32, layer 3, tree 5,
        // msg = 0..16, leaf idx = 173. The Python implementation was
        // itself sanity-checked against the section 6 FORS vectors
        // above (skGen + pkGen) before generating these.
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let sk: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let mut base = Adrs::new();
        base.set_layer(3);
        base.set_tree(5);
        let msg: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let root = xmss_pkgen(&pk, &sk, &base);
        assert_eq!(encode_hex(&root), "22528476ad4bfe671d0c394cd983ad8d");
        let sig = xmss_sign(&msg, &pk, &sk, &base, 173);
        assert_eq!(sig.len(), (SLH_LEN + SLH_H_PRIME as usize) * SLH_N);
        assert_eq!(
            encode_hex(&sig[..48]),
            "c6d23793a9969129ef2f4a792d9a7d42cd696e435e2655f5a2e34b666abd8985c4e91d2bd1df5e9ad0451067c59f6b19"
        );
        assert_eq!(
            encode_hex(&sig[SLH_LEN * SLH_N..(SLH_LEN + 1) * SLH_N]),
            "862f594d8639c1bbdcdd80679f95204f"
        );
        assert_eq!(encode_hex(&sig[sig.len() - 16..]), "c906d27f402bfb6a7261d483b8868167");
        // pkFromSig recovers exactly the pkGen root for edge and
        // interior leaves, and rejects a wrong-length signature.
        assert_eq!(xmss_pk_from_sig(&sig, &msg, &pk, &base, 173), Some(root));
        for idx in [0u32, 511] {
            let s = xmss_sign(&msg, &pk, &sk, &base, idx);
            assert_eq!(xmss_pk_from_sig(&s, &msg, &pk, &base, idx), Some(root));
        }
        assert_eq!(xmss_pk_from_sig(&sig[..32], &msg, &pk, &base, 173), None);
    }
}

// ---------------------------------------------------------------------
// Hypertree (FIPS 205 section 8): d = 7 XMSS layers of height h' = 9
// over the 2^63 leaves of the full tree. idx_tree carries the low
// h - h' = 54 bits of the leaf index; each layer consumes the low h'
// bits for its leaf and shifts the rest up to the next layer's tree.
// ---------------------------------------------------------------------

/// One XMSS signature inside a hypertree signature: (len + h') * n.
pub const SLH_XMSS_SIG_BYTES: usize = (SLH_LEN + SLH_H_PRIME as usize) * SLH_N;
/// A full hypertree signature: d * (len + h') * n bytes.
pub const SLH_HT_SIG_BYTES: usize = SLH_D as usize * SLH_XMSS_SIG_BYTES;

/// ht_PKgen (FIPS 205 Algorithm 13): the hypertree public key is the
/// XMSS public key of the top layer (layer d - 1) at tree 0.
pub fn ht_pkgen(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N]) -> [u8; SLH_N] {
    let mut base = Adrs::new();
    base.set_layer(SLH_D - 1);
    base.set_tree(0);
    xmss_pkgen(pk_seed, sk_seed, &base)
}

/// ht_sign (FIPS 205 Algorithm 14): sign the n-byte message `msg`
/// (the FORS public key in SLH-DSA) at leaf (idx_tree, idx_leaf),
/// producing d XMSS signatures, bottom layer first. Each layer signs
/// the root recovered from the layer below. Panics if idx_leaf >=
/// 2^h' or idx_tree >= 2^(h - h').
pub fn ht_sign(
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    idx_tree: u64,
    idx_leaf: u32,
) -> Vec<u8> {
    assert!(idx_leaf < (1 << SLH_H_PRIME), "HT leaf index out of range");
    assert!(idx_tree < (1u64 << (SLH_H - SLH_H_PRIME)), "HT tree index out of range");
    let mut base = Adrs::new();
    base.set_layer(0);
    base.set_tree(idx_tree as u128);
    let mut sig = xmss_sign(msg, pk_seed, sk_seed, &base, idx_leaf);
    let mut root = xmss_pk_from_sig(&sig, msg, pk_seed, &base, idx_leaf)
        .expect("xmss_pk_from_sig on a fresh xmss_sign output");
    let mut tree = idx_tree;
    let mut leaf = idx_leaf;
    for j in 1..SLH_D {
        leaf = (tree & ((1u64 << SLH_H_PRIME) - 1)) as u32;
        tree >>= SLH_H_PRIME;
        base.set_layer(j);
        base.set_tree(tree as u128);
        let layer_sig = xmss_sign(&root, pk_seed, sk_seed, &base, leaf);
        if j < SLH_D - 1 {
            root = xmss_pk_from_sig(&layer_sig, &root, pk_seed, &base, leaf)
                .expect("xmss_pk_from_sig on a fresh xmss_sign output");
        }
        sig.extend_from_slice(&layer_sig);
    }
    debug_assert_eq!(sig.len(), SLH_HT_SIG_BYTES);
    let _ = leaf;
    sig
}

/// ht_pkFromSig (FIPS 205 Algorithm 15, returning the recovered root
/// instead of a boolean): walk the d XMSS signatures bottom-up and
/// return the recovered hypertree root. Returns None if `sig` is not
/// d * (len + h') * n bytes or an index is out of range. Callers
/// compare the result against PK.root (see ht_verify).
pub fn ht_pk_from_sig(
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    idx_tree: u64,
    idx_leaf: u32,
) -> Option<[u8; SLH_N]> {
    if sig.len() != SLH_HT_SIG_BYTES
        || idx_leaf >= (1 << SLH_H_PRIME)
        || idx_tree >= (1u64 << (SLH_H - SLH_H_PRIME))
    {
        return None;
    }
    let mut base = Adrs::new();
    base.set_layer(0);
    base.set_tree(idx_tree as u128);
    let mut node = xmss_pk_from_sig(
        &sig[..SLH_XMSS_SIG_BYTES],
        msg,
        pk_seed,
        &base,
        idx_leaf,
    )?;
    let mut tree = idx_tree;
    for j in 1..SLH_D {
        let leaf = (tree & ((1u64 << SLH_H_PRIME) - 1)) as u32;
        tree >>= SLH_H_PRIME;
        base.set_layer(j);
        base.set_tree(tree as u128);
        let chunk = &sig[j as usize * SLH_XMSS_SIG_BYTES..(j as usize + 1) * SLH_XMSS_SIG_BYTES];
        node = xmss_pk_from_sig(chunk, &node, pk_seed, &base, leaf)?;
    }
    Some(node)
}

/// ht_verify (FIPS 205 Algorithm 15): true iff the hypertree
/// signature recovers exactly `pk_root`.
pub fn ht_verify(
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    pk_root: &[u8; SLH_N],
    idx_tree: u64,
    idx_leaf: u32,
) -> bool {
    ht_pk_from_sig(sig, msg, pk_seed, idx_tree, idx_leaf) == Some(*pk_root)
}

#[cfg(test)]
mod ht_tests {
    use super::*;
    use crate::hex::encode as encode_hex;

    #[test]
    fn ht_pkgen_and_layer0_match_python_hashlib() {
        // Vectors generated independently with Python hashlib using
        // the FIPS 205 section 8 + 11.2 formulas at n = 16, h = 63,
        // d = 7, h' = 9: PK.seed = 0..16, SK.seed = 16..32,
        // msg = 0..16, idx_tree = 0x123456789AB, idx_leaf = 173.
        // The Python implementation was itself sanity-checked
        // against the section 7 XMSS vectors above before use.
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let sk: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let msg: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let root = ht_pkgen(&pk, &sk);
        assert_eq!(encode_hex(&root), "a0e14f4722b8a32c27f353d31771a86f");
        let sig = ht_sign(&msg, &pk, &sk, 0x123456789AB, 173);
        assert_eq!(sig.len(), SLH_HT_SIG_BYTES);
        // Layer 0 of the hypertree signature is exactly the XMSS
        // signature under (layer 0, tree = idx_tree).
        assert_eq!(encode_hex(&sig[..48]), "c87f795ede1291c6b84fdf9d0a0b04ee9c81f54866d8ae400ed22ed997a304a8ca2918f6aec014f0100530f0e192a67c");
        assert_eq!(
            encode_hex(&sig[SLH_LEN * SLH_N..(SLH_LEN + 1) * SLH_N]),
            "151cd7aefa7c1d4c0ca64a6bf4868882"
        );
        assert_eq!(
            encode_hex(&sig[SLH_XMSS_SIG_BYTES - SLH_N..SLH_XMSS_SIG_BYTES]),
            "2ae31f2722da9660c91e4802e0018392"
        );
    }

    #[test]
    fn ht_sign_verify_roundtrip() {
        let pk: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let sk: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let msg: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        let root = ht_pkgen(&pk, &sk);
        for (idx_tree, idx_leaf) in [(0u64, 0u32), (0x123456789AB, 173), ((1u64 << 54) - 1, 511)] {
            let sig = ht_sign(&msg, &pk, &sk, idx_tree, idx_leaf);
            assert_eq!(sig.len(), SLH_HT_SIG_BYTES);
            assert!(ht_verify(&sig, &msg, &pk, &root, idx_tree, idx_leaf));
            assert_eq!(
                ht_pk_from_sig(&sig, &msg, &pk, idx_tree, idx_leaf),
                Some(root)
            );
        }
        // Wrong message, wrong leaf, and truncated signature all fail.
        let sig = ht_sign(&msg, &pk, &sk, 7, 9);
        let other: [u8; SLH_N] = core::array::from_fn(|i| 255 - i as u8);
        assert!(!ht_verify(&sig, &other, &pk, &root, 7, 9));
        assert!(!ht_verify(&sig, &msg, &pk, &root, 7, 10));
        assert!(!ht_verify(&sig[..sig.len() - 16], &msg, &pk, &root, 7, 9));
        assert_eq!(ht_pk_from_sig(&sig[..32], &msg, &pk, 7, 9), None);
    }
}

// ---------------------------------------------------------------------
// SLH-DSA top level (FIPS 205 section 9, Algorithms 21-24, internal
// functions with explicit seed/opt_rand inputs so every step is
// deterministic and KAT-testable; the pure/randomized external
// variants differ only in how SK.seed/SK.prf/PK.seed and opt_rand are
// sampled, which is the caller's responsibility in this std-only
// crate). Parameter set: SLH-DSA-SHA2-128s (n=16, h=63, d=7, h'=9,
// a=12, k=14, lg_w=4, m=30).
// ---------------------------------------------------------------------

/// FORS signature size: k * (1 + a) * n = 2912 bytes.
pub const SLH_FORS_SIG_BYTES: usize = SLH_K as usize * (1 + SLH_A as usize) * SLH_N;

/// Split the m-byte H_msg digest (FIPS 205 Algorithms 22/24): the
/// first ceil(k*a/8) bytes are the FORS message digest md, the next
/// ceil((h - h')/8) bytes encode idx_tree (taken mod 2^(h - h')), and
/// the last ceil(h'/8) bytes encode idx_leaf (mod 2^h').
pub fn slh_digest_split(digest: &[u8]) -> (Vec<u8>, u64, u32) {
    assert_eq!(digest.len(), SLH_M, "H_msg digest must be m bytes");
    let md_len = ((SLH_K * SLH_A) as usize).div_ceil(8);
    let tree_len = ((SLH_H - SLH_H_PRIME) as usize).div_ceil(8);
    let md = digest[..md_len].to_vec();
    let mut idx_tree: u64 = 0;
    for &b in &digest[md_len..md_len + tree_len] {
        idx_tree = (idx_tree << 8) | b as u64;
    }
    idx_tree &= (1u64 << (SLH_H - SLH_H_PRIME)) - 1;
    let mut idx_leaf: u32 = 0;
    for &b in &digest[md_len + tree_len..] {
        idx_leaf = (idx_leaf << 8) | b as u32;
    }
    idx_leaf &= (1u32 << SLH_H_PRIME) - 1;
    (md, idx_tree, idx_leaf)
}

/// Parse an SLH-DSA secret-key file's contents: either the raw 64-byte
/// secret key or its 128-character hex encoding (surrounding ASCII
/// whitespace is trimmed). Rejects an all-zero key. Used by the
/// production signing CLIs, which take SLH-DSA keys only from files
/// (never from hex on the command line).
pub fn parse_slh_sk_bytes(raw: &[u8]) -> Result<[u8; SLH_SK_BYTES], WireError> {
    if raw.len() == SLH_SK_BYTES {
        let sk: [u8; SLH_SK_BYTES] = raw.try_into().unwrap();
        if sk == [0u8; SLH_SK_BYTES] {
            return Err(WireError::InvalidPayload(
                "SLH-DSA secret key must not be all-zero".into(),
            ));
        }
        return Ok(sk);
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| WireError::InvalidPayload("SLH-DSA key file is not valid UTF-8 hex".into()))?
        .trim();
    if text.len() != 2 * SLH_SK_BYTES || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WireError::InvalidPayload(format!(
            "SLH-DSA key file must be {} raw bytes or {} hex chars",
            SLH_SK_BYTES,
            2 * SLH_SK_BYTES
        )));
    }
    let decoded = crate::hex::decode(text)?;
    let sk: [u8; SLH_SK_BYTES] = decoded
        .try_into()
        .map_err(|_| WireError::InvalidPayload("SLH-DSA key hex has wrong length".into()))?;
    if sk == [0u8; SLH_SK_BYTES] {
        return Err(WireError::InvalidPayload(
            "SLH-DSA secret key must not be all-zero".into(),
        ));
    }
    Ok(sk)
}

/// slh_keygen_internal (FIPS 205 Algorithm 21) with the three secret
/// seeds supplied explicitly: SK = SK.seed || SK.prf || PK.seed ||
/// PK.root (4n bytes), PK = PK.seed || PK.root (2n bytes), where
/// PK.root = ht_PKgen(PK.seed, SK.seed).
const DOMAIN_SLH_SK_SEED: &[u8] = b"Mastercoin:SLH-DSA:SkSeed:v1";
const DOMAIN_SLH_SK_PRF: &[u8] = b"Mastercoin:SLH-DSA:SkPrf:v1";
const DOMAIN_SLH_PK_SEED: &[u8] = b"Mastercoin:SLH-DSA:PkSeed:v1";

/// Derive this purpose's 16-byte seed component from the master seed:
/// `Trunc_16(HMAC-SHA256(master_seed, domain || purpose))`.
fn slh_derive_component(master_seed: &[u8; 32], domain: &[u8], purpose: u8) -> [u8; SLH_N] {
    let mut info = Vec::with_capacity(domain.len() + 1);
    info.extend_from_slice(domain);
    info.push(purpose);
    let mac = hmac_sha256(master_seed, &info);
    mac[..SLH_N].try_into().unwrap()
}

/// Deterministically derive a purpose-separated SLH-DSA-SHA2-128s
/// keypair from a 32-byte master seed (job 20261214-2139 steps 2+4).
/// The mandatory 1-byte purpose (`0x01 = MCQR_L1_RECOVERY`,
/// `0x02 = WOT_ATTESTATION`, `0x03 = WOT_BOND_DELEGATION`, matching
/// `McpqPurpose`) is bound into all three FIPS 205 seed components,
/// so one master seed yields unrelated keypairs per purpose: an L1
/// MCQR SLH-DSA key can never sign as a WoT key. SLH-DSA is stateless,
/// so re-deriving and re-signing with the result is always safe.
pub fn slh_keypair_from_master_seed(
    master_seed: &[u8; 32],
    purpose: u8,
) -> Result<([u8; SLH_SK_BYTES], [u8; SLH_PK_BYTES]), WireError> {
    if !(0x01..=0x03).contains(&purpose) {
        return Err(WireError::InvalidPayload(format!(
            "SLH-DSA purpose 0x{purpose:02x} out of range 0x01..=0x03"
        )));
    }
    if *master_seed == [0u8; 32] {
        return Err(WireError::InvalidPayload(
            "SLH-DSA master_seed must not be all-zero".into(),
        ));
    }
    let sk_seed = slh_derive_component(master_seed, DOMAIN_SLH_SK_SEED, purpose);
    let sk_prf = slh_derive_component(master_seed, DOMAIN_SLH_SK_PRF, purpose);
    let pk_seed = slh_derive_component(master_seed, DOMAIN_SLH_PK_SEED, purpose);
    Ok(slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed))
}

pub fn slh_keygen_internal(
    sk_seed: &[u8; SLH_N],
    sk_prf: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
) -> ([u8; SLH_SK_BYTES], [u8; SLH_PK_BYTES]) {
    let pk_root = ht_pkgen(pk_seed, sk_seed);
    let mut sk = [0u8; SLH_SK_BYTES];
    sk[..SLH_N].copy_from_slice(sk_seed);
    sk[SLH_N..2 * SLH_N].copy_from_slice(sk_prf);
    sk[2 * SLH_N..3 * SLH_N].copy_from_slice(pk_seed);
    sk[3 * SLH_N..].copy_from_slice(&pk_root);
    let mut pk = [0u8; SLH_PK_BYTES];
    pk[..SLH_N].copy_from_slice(pk_seed);
    pk[SLH_N..].copy_from_slice(&pk_root);
    (sk, pk)
}

/// slh_sign_internal (FIPS 205 Algorithm 22) with an explicit
/// `opt_rand` (n bytes): the deterministic variant passes PK.seed,
/// the hedged variant passes fresh randomness. Signature layout:
/// R (n) || FORS sig (k*(1+a)*n) || HT sig (d*(len+h')*n) = 7,856
/// bytes.
pub fn slh_sign_internal(msg: &[u8], sk: &[u8; SLH_SK_BYTES], opt_rand: &[u8]) -> Vec<u8> {
    assert_eq!(opt_rand.len(), SLH_N, "opt_rand must be n bytes");
    let sk_seed: [u8; SLH_N] = sk[..SLH_N].try_into().unwrap();
    let sk_prf: [u8; SLH_N] = sk[SLH_N..2 * SLH_N].try_into().unwrap();
    let pk_seed: [u8; SLH_N] = sk[2 * SLH_N..3 * SLH_N].try_into().unwrap();
    let pk_root: [u8; SLH_N] = sk[3 * SLH_N..].try_into().unwrap();
    let r = prf_msg(&sk_prf, opt_rand, msg);
    let digest = hash_msg(&r, &pk_seed, &pk_root, msg);
    let (md, idx_tree, idx_leaf) = slh_digest_split(&digest);
    let mut base = Adrs::new();
    base.set_layer(0);
    base.set_tree(idx_tree as u128);
    base.set_keypair(idx_leaf);
    let fors_sig = fors_sign(&md, &pk_seed, &sk_seed, &base);
    let fors_pk = fors_pk_from_sig(&fors_sig, &md, &pk_seed, &base)
        .expect("fors_pk_from_sig on a fresh fors_sign output");
    let ht_sig = ht_sign(&fors_pk, &pk_seed, &sk_seed, idx_tree, idx_leaf);
    let mut sig = Vec::with_capacity(SLH_SIG_BYTES);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&fors_sig);
    sig.extend_from_slice(&ht_sig);
    debug_assert_eq!(sig.len(), SLH_SIG_BYTES);
    sig
}

/// slh_verify_internal (FIPS 205 Algorithm 24): recover the FORS
/// public key from the digest-selected indices, then ht_verify it
/// against PK.root. Any malformed length fails closed.
pub fn slh_verify_internal(msg: &[u8], sig: &[u8], pk: &[u8; SLH_PK_BYTES]) -> bool {
    if sig.len() != SLH_SIG_BYTES {
        return false;
    }
    let pk_seed: [u8; SLH_N] = pk[..SLH_N].try_into().unwrap();
    let pk_root: [u8; SLH_N] = pk[SLH_N..].try_into().unwrap();
    let r: [u8; SLH_N] = sig[..SLH_N].try_into().unwrap();
    let fors_sig = &sig[SLH_N..SLH_N + SLH_FORS_SIG_BYTES];
    let ht_sig = &sig[SLH_N + SLH_FORS_SIG_BYTES..];
    let digest = hash_msg(&r, &pk_seed, &pk_root, msg);
    let (md, idx_tree, idx_leaf) = slh_digest_split(&digest);
    let mut base = Adrs::new();
    base.set_layer(0);
    base.set_tree(idx_tree as u128);
    base.set_keypair(idx_leaf);
    let Some(fors_pk) = fors_pk_from_sig(fors_sig, &md, &pk_seed, &base) else {
        return false;
    };
    ht_verify(ht_sig, &fors_pk, &pk_seed, &pk_root, idx_tree, idx_leaf)
}

#[cfg(test)]
mod slh_tests {
    use super::*;
    use crate::hex::encode as encode_hex;

    fn test_keys() -> ([u8; SLH_SK_BYTES], [u8; SLH_PK_BYTES]) {
        let sk_seed: [u8; SLH_N] = core::array::from_fn(|i| 16 + i as u8);
        let sk_prf: [u8; SLH_N] = core::array::from_fn(|i| 32 + i as u8);
        let pk_seed: [u8; SLH_N] = core::array::from_fn(|i| i as u8);
        slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed)
    }

    #[test]
    fn slh_digest_split_known_values() {
        // digest = 0..30; expected values computed independently
        // (Python int.from_bytes over the FIPS 205 Algorithm 22
        // split: md = bytes 0..21, idx_tree = bytes 21..28 taken
        // mod 2^54, idx_leaf = bytes 28..30 taken mod 2^9).
        let digest: Vec<u8> = (0u8..30).collect();
        let (md, idx_tree, idx_leaf) = slh_digest_split(&digest);
        assert_eq!(encode_hex(&md), "000102030405060708090a0b0c0d0e0f1011121314");
        assert_eq!(idx_tree, 0x15161718191a1b);
        assert_eq!(idx_leaf, 29);
    }

    #[test]
    fn slh_keygen_layout_and_root() {
        let (sk, pk) = test_keys();
        assert_eq!(sk.len(), SLH_SK_BYTES);
        assert_eq!(pk.len(), SLH_PK_BYTES);
        // PK.root inside SK and PK is exactly ht_PKgen's output for
        // the section 8 KAT seeds (see ht_tests).
        assert_eq!(encode_hex(&pk[SLH_N..]), "a0e14f4722b8a32c27f353d31771a86f");
        assert_eq!(&sk[3 * SLH_N..], &pk[SLH_N..]);
        assert_eq!(&sk[2 * SLH_N..3 * SLH_N], &pk[..SLH_N]);
    }

    #[test]
    fn master_seed_derivation_is_purpose_separated() {
        let master = [0x42u8; 32];
        let (sk1, pk1) = slh_keypair_from_master_seed(&master, 0x01).unwrap();
        let (sk1b, pk1b) = slh_keypair_from_master_seed(&master, 0x01).unwrap();
        assert_eq!((sk1, pk1), (sk1b, pk1b), "derivation is deterministic");
        let (_sk2, pk2) = slh_keypair_from_master_seed(&master, 0x02).unwrap();
        let (_sk3, pk3) = slh_keypair_from_master_seed(&master, 0x03).unwrap();
        assert_ne!(pk1, pk2);
        assert_ne!(pk1, pk3);
        assert_ne!(pk2, pk3);
        // A signature under one purpose never verifies under another.
        let pk_seed: [u8; SLH_N] = pk1[..SLH_N].try_into().unwrap();
        let sig = slh_sign_internal(b"purpose separation", &sk1, &pk_seed);
        assert!(slh_verify_internal(b"purpose separation", &sig, &pk1));
        assert!(!slh_verify_internal(b"purpose separation", &sig, &pk2));
        // Invalid inputs fail closed.
        assert!(slh_keypair_from_master_seed(&master, 0x00).is_err());
        assert!(slh_keypair_from_master_seed(&master, 0x04).is_err());
        assert!(slh_keypair_from_master_seed(&[0u8; 32], 0x01).is_err());
    }

    #[test]
    fn slh_sign_verify_roundtrip_and_determinism() {
        let (sk, pk) = test_keys();
        let pk_seed: [u8; SLH_N] = pk[..SLH_N].try_into().unwrap();
        let msg = b"mastercoin slh-dsa section 9 roundtrip";
        // Deterministic variant: opt_rand = PK.seed.
        let sig = slh_sign_internal(msg, &sk, &pk_seed);
        assert_eq!(sig.len(), SLH_SIG_BYTES);
        assert_eq!(sig.len(), 7856);
        assert!(slh_verify_internal(msg, &sig, &pk));
        // Same inputs, byte-identical signature.
        assert_eq!(sig, slh_sign_internal(msg, &sk, &pk_seed));
        // Hedged variant: a different opt_rand still verifies, and
        // produces a different R (hence a different signature).
        let opt_rand: [u8; SLH_N] = core::array::from_fn(|i| 0xA0 + i as u8);
        let sig2 = slh_sign_internal(msg, &sk, &opt_rand);
        assert!(slh_verify_internal(msg, &sig2, &pk));
        assert_ne!(sig, sig2);
    }

    #[test]
    fn slh_verify_rejects_tampering() {
        let (sk, pk) = test_keys();
        let pk_seed: [u8; SLH_N] = pk[..SLH_N].try_into().unwrap();
        let msg = b"tamper target";
        let sig = slh_sign_internal(msg, &sk, &pk_seed);
        assert!(slh_verify_internal(msg, &sig, &pk));
        // Wrong message and wrong public key fail.
        assert!(!slh_verify_internal(b"tamper target!", &sig, &pk));
        let (_, pk2) = slh_keygen_internal(
            &[7u8; SLH_N],
            &[8u8; SLH_N],
            &[9u8; SLH_N],
        );
        assert!(!slh_verify_internal(msg, &sig, &pk2));
        // One flipped byte in each signature region fails: R, the
        // FORS signature, and the hypertree signature.
        for pos in [0usize, SLH_N + 100, SLH_SIG_BYTES - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            assert!(!slh_verify_internal(msg, &bad, &pk), "flip at {pos}");
        }
        // Truncated and extended signatures fail closed.
        assert!(!slh_verify_internal(msg, &sig[..sig.len() - 1], &pk));
        let mut long = sig.clone();
        long.push(0);
        assert!(!slh_verify_internal(msg, &long, &pk));
    }
}
#[cfg(test)]
mod acvp_tests {
    //! Official NIST ACVP known-answer tests for SLH-DSA-SHA2-128s
    //! (FIPS 205), from the usnistgov/ACVP-Server `gen-val` vector sets
    //! `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, and
    //! `SLH-DSA-sigVer-FIPS205` (prompt.json + expectedResults.json).
    //! These are the independent oracle for the implementation above:
    //! the Python/hashlib cross-checks in the other test modules share
    //! an author with this code, these vectors do not.
    use super::*;

    fn hx(s: &str) -> Vec<u8> {
        crate::hex::decode(s).expect("ACVP hex")
    }
    fn arr16(s: &str) -> [u8; SLH_N] {
        hx(s).try_into().expect("16-byte ACVP field")
    }

    const KG0_SKSEED: &str = "1010a04fbdbbe331ef54e52b4e58bcb0";

    const KG0_SKPRF: &str = "0a7334ac5998af386cd155d989d6246c";

    const KG0_PKSEED: &str = "50db57e8f03f02b7c670e4611f07c8cf";

    const KG0_PK: &str = "50db57e8f03f02b7c670e4611f07c8cf3c91e93cd3e8586312337465d64b2056";

    const KG0_SK: &str = "1010a04fbdbbe331ef54e52b4e58bcb00a7334ac5998af386cd155d989d6246c50db57e8f03f02b7c670e4611f07c8cf\
        3c91e93cd3e8586312337465d64b2056";

    const KG1_SKSEED: &str = "b7b737f12b3126a62c1ab73d2ca01ade";

    const KG1_SKPRF: &str = "c2167a2459932e6ff8f10367f8467f46";

    const KG1_PKSEED: &str = "9f564c6ab55a5f663f8bc049666efc89";

    const KG1_PK: &str = "9f564c6ab55a5f663f8bc049666efc896b21acb2abf1d74e993fc76e06db1962";

    const KG1_SK: &str = "b7b737f12b3126a62c1ab73d2ca01adec2167a2459932e6ff8f10367f8467f469f564c6ab55a5f663f8bc049666efc89\
        6b21acb2abf1d74e993fc76e06db1962";

    const SD0_SK: &str = "aaef69f9251caf0e46af9fe02980b51773bb68a149c9e387e20f94313784ace6e9c46d9a2af2e8f6378f9c3c66373768\
        2aaf2900814f1812761a8c42900455a9";

    const SD0_MSG: &str = "a0";

    const SD0_SIG: &str = "d48f6700fb8349535f48647335699fa4bd8db44be90ade3f30a354503cc99143ac1ad8be7eaf163840d0b2f17ae93f52\
        730cb5dfb141dd49f1ae53803ee63a004f3dec8b5768fb9c9c63cd3d97578448fa154ae0ef0b961b39fdecfa9ca8ebe6\
        90bcc52d128501cc5d25592dc21032182d5cbb53d6bf1d75378aeb6dae11e8507344c1ad22e6d2d31a8a30d77bf7c12a\
        7cfaebf9c5e34953b749bc2b0644cee7b3c1cbd6376b05de176dea6f80e50f6c4f3bfa05d6245c538ae6216723e91ee9\
        ed6151a39b24da1b81e57bf9306d5378b65afd0ad9885a3ca60e937067e51e087dbcbc7784d7f77af65197c51aa769f2\
        b9b6690bdc0662126ed1e0fe0652332b6a3c012a8d9edb26be0031313d712f06eed6914cca1d7acff8dcecb7e3b7efe1\
        7002ad90c145e5165ed9d919dc46af9c6e6497c674954b86c6b6f5d805d3e802aee4efaf342b07e070adf54c4a911784\
        ef39a7c13a0015f7b5b707841d3b563698f25b2d82d9dc73d5943d0b0251618cd171dfeff7151f74cf42ec5f6f14798a\
        c214679a20feb55fdb7ff78d24b895d1d30e7a3971b22f609369deefd1de977a877a361cb57efedaa91d1ec5498290b8\
        86417d679a4f180ad3bbf7fc11c28830c17ab0091a38717823621c9c9f486239c1859b7db71217e65b1fd17a9a2ce4ad\
        eca4ca6383e5977a5bf91a44178d4f234ec3d588d03bf60ae8bff3c29b37bc0edaea4bc7de087aced4a843951ddb16b1\
        354bedac16a48a8ddb116eedb8c52155f1f6959b3faffcc1d4e9efcf634577651983cd15035d104dcc9e6d8285dc65a5\
        94f518ce63a18283414df6e707905bbafc334a477b876c70f9268bebeac9cc35ec6fc8b40c2d385ff8c45ee42895c024\
        6a94319220f26ef5c36dcbebfa1c85be539175c15aa88007a2d855fc5d6b88167420c3e62703358cff3404dfb7dfbd76\
        a83bb3fe7754dbdd8b7ff3a525d1103b416448994ddeb1a2b71d643237a917008b970bb1573d8e63792e7db80f1ab69d\
        eef57f1898f6b1b2ae5c9dd28ed0c5619bc9c43e96cce9e8e1902b2ee65c73eece41dffb73731e215795e14fa9df5927\
        e13f8897757c315d482f682ecad7dadfc7536ece21073e7f0b0724027c42f2ae5a444800e33a808d90cfc77c05a0e7ee\
        bfef4dc379e3974d891522e6119dc148b3ea6596085e590df7ee55b2d3ff3af1165d46e640aa4be345379f21f35a8739\
        ecae3e7b4a194e18b9680905e53c1b93a3d0c4e0718d8b6bd33d9f85f7ee04426ccc4c9ffbb07c05e1fcfbfed2b46436\
        71aefd509b37cda85ec59ed5ef65ff28fdec296e90a2993f4db67fbcab0cea9d5ffe5b1e9a8cee94bfa462c809885d2b\
        f5dc99b1e3222e5755f0d8ad7dc052677c4a4861a85cc057b9c47a4f965df554164436e24ffb83d9e061d3e356c61900\
        ae471bd94875ad102dca8387bcfafcfb85fcd4c2a85b199ab07933b2f979111f37abb58dfefdc25f156693e8ae1b9d57\
        776d03326f313b1d28c958101726d0f096be032d607316bcebab8e7ac99f16fcb01f6c0ab741714540b3426540c4807f\
        fe2f9d5574906969b689ae8cc9edd673d9e96cd9ca63ef3b098a5c7ae1a50172e7f5c0ec68bb8b091c74b2d1d7bb36ec\
        8072fc51674a6f6bbe0b21e97288e5ae22b071965cbdb31d6515c0717e54519bf7b363a0cf6b6938100897c403df367f\
        e184b5062eb36de526ab92c481366e81787c70a3c18439eeaa1d53f50ae3bd00dce93abc6e8e125b1ae8fc714207942a\
        9ab4005102148963118708abc876302308a17a44fa1b527e7b3408ac44d233b68f6d5a5e0ae727c04613b85cafe8962b\
        5aef471fcf59ffdc09889ffa92655a79912faed5646a95ba48b874f1c19f5fd52237a2a47fb556af4be930d5c7b7657e\
        3a8eb96f686754695849090677cbe8582919907bbb816fa8a87c2f9b86c3b37ed8f4faa7dc4172ef6f47189f6f80a89f\
        e301116a531d199780f25313791b69da2ac6c8b0bbdb64eb60f4e2d8a9159ddb0b48ee49229659f3e1040d444b99b310\
        1fc178c044446071c164a26f62231911fb7ff3eb14f5086ba86c8c73944276005ad4737b9144bb7dbc7fcdb39f40ad32\
        180a31b19196ca57fe56d28d4d21a3ebdcb015e4b325392ac1753efdcbc43ad79f5cb73f3b25c95548a82d3188dc86a3\
        7a8c07b71afdf17402d44f5c503c6eaa8f37cd1060f8d27340d59e9e03fbcbc725622060f134a03bcfca9d5f53b97871\
        fa144a411fadc46b782b93b8a98a5d39837360eb4c5552d8805fe3351396ea54b3af92497851dc00411177649ce703cc\
        44d484ee1acf92b2120448c782d0bcc0c46b68f45b93af6842eb6fac411418ecde21b03c85d9896dc6910411a1b44196\
        ceae765901f1f6fb76a0fa3f07547aac542ced23ddfa2eebc1438e8eb6d11e0d693d2aaefedf09402d6c447f81cf6294\
        642aa0ddc369c12eb49bf7ce3a16b467ec6e57b475961586348e0c5ebb8cd1c2d6b089f5a7310b1b0364f90888324759\
        0997ad1c203d014d609e746714eb9562c2d1565ed27ef3c64bfa6b65310f24b1d51b4d87b8e2c47cf09c3acfdea633ae\
        1aef2460c8bc6a92d46469b70c734eef50f2cd16dc24e1fc75f2538bba0d32793b1706378822c05c4f31be07851260ca\
        ced243cce3819853e712d8fadd4eeb5eb8c83ddab4098b7f4010d56284192c89577c61cac6dc2179e8ee6775a0f1d1d1\
        d60ea12bebef8496c0e74e5c142d0755344398fed776eb74b901f2f5d38b90359cbada13f246f53f95f80e3bf4c30c49\
        b38b45d602e1035579e2182da8a4308d08373686479c70dd36007f6553f986ab63e8be5cf73b772da88b80fa5beb287b\
        11a00e6543d23e96d5f690ceb8ef61fd6dddd7cc7be3c2e886d5454b60d5d5629dc6da727c6fef1799c95cd4d0cd76ab\
        1cd87d489daff7677789745d0a522edd434880984d3817957f6fd0eb6afea9d1a322adf402336f90d1da4795911dbaf9\
        78e7cb02272e81607b36b7c90c8eb867bc258d0cf5f0e70794841a6c9f3f68d6c9a02805b2ca4aced2e36ca914ef28de\
        808e6738fd099b03296ab06fdb730f0046206f2c00317890d33f5082ab9ac01a76b59a928b9f40110a4655e96eefdbcb\
        f06bb6753db80863f3d9900b9ba6e78b564e6572308f7e5e0f3a4acab6269b3d382448e0a272da1b3fdc9bf628f933a9\
        e289c2d25acee21fa4c1ba5f21d44c34e83115538b414f683f8ba5b010a915c209b3a5688d0f7ce48b6f07fcbd029b7b\
        04384f1aee5ae652106867255ad2b21560b4bab259760f80f98d04ea1be647c77feaf44a8a6d12d1b2eae5ca400b3a46\
        3d6c5feb2e3f21c7f14bc09bc170568a33c6a29f358183dd014c5a1d8f6082916e1d27b64c3e42e694b43375fe141a10\
        a0d409fec24c2692c2418014e879a11a037982e8cc09223707e90651f61aa77bca9cc922ea41204d157f329c1d20841c\
        dd92e7cbb96b1db11f81a450fd72fc02624fad5b986e4bd81c4edfbb24bc9991c393e256aa72067141ffa1cd6460a45b\
        6384b940702fa7781c353a2a694256517a14c3e4c70358c26d7f200f9a687ecf0ef97593158cb8ed666f12b40a55f3ef\
        4d878a7a6fe102a701e912a7c4ea0bacb63bad8836abe2c1aa60b6ea1b5ef3a31a5c1fe5afc3a1abe1800b7298101ea9\
        cd0ada79120e0dd7916323b5f1123f0e6a52e3e84d82365f5d5d23b3f997733b1664edd74121c901681d71ebc966971b\
        d34bf167b16dba1af3b098e5365e0e81d3b8ce30528f8dc5a9e5e52c7258094bb088410c5d255cdb1a0598745781fe0c\
        cb76224f796fd969060694a638510a2b184d4919ce89974bf1d795e9d9089bf2e79feb40df50f0f8f59b8447931fb1ce\
        74d2b280a5386c806cae7a67641dfd9f8a80c79b2b81b4fbfbb6a4224e5ca3941b0e59b0422055bdc2f5b55218c21eeb\
        5e8afcab825c25506ab1d1d8992845ab2ff0c5b04d007510961e673b1079266c2de38b943cd8811ac0cbee692c81a7ce\
        beaed7c1c32874a33cd625f1276f6d512d0f9cc8e417f57ae49d788dc87589facade75801b779a50326fdd04fdab4c79\
        baa20b41e38dd4a5b0c10d3f7d3ee72024c3af487678f151836148536cf237255c297f1b49a7a662c21b7a53e83a6df4\
        f17ba21a41886761519c04786422f1a8079077adc377d94932c59c5def14f6a972fd30e0cf21c7c9a567ee0c4cc78315\
        9abe24698db19e585740ff6f20ec5579c58657b35f3e7d75afa6249b458cea940738ae37872508b4a37a4d6b6bf4564c\
        de6b97c425fca9df4bde92e5a76d82b751305ca77839d6f7b4941047e4aa1a964815edd319f9b193f7d1519045287032\
        18edfa5f913f9be2dfa7d18e565fcf5e02243e889ce5057251c8f5c59f011d88492877c465eaaf51f87d07e7b88e7a3c\
        54937d335e6e4afe49d6df67bcc2fd8bd2d7be547e67b081411d173192af6f66be490bdca7dda4355bc10c5206a42a0d\
        7227dd554bcd9086769fe53a87e80e752eccd37ca5201d6e8c1b4f83202389c571f61f463273e9be365d3fee21deda76\
        38b504c70f969edcf7fa82c19ef7bbbfcb7b1803c3c81213d939e3febb0eb2e532bcd1344634c062b6d949f91fed7e51\
        309c24cc2e50ba1af7679b468ecc9a1997e96cece40ff6dbefc7f9c3ba3a1ad7ea5730fc07452dc794af012133b76c17\
        fcb57e435a35c89e67458f845e051fcb8a617bcc02665a2a0dbfa3eb31ad5bee01c720820aaf6918306841fade59ddf1\
        be08696b31c817af46806b5357bee08ddec70e51408ea89bf9766996ee3dc7aa213d1f8d3f440d4f4151fc5810f18db0\
        e9b8027f67daa8af268b96842e36ae86c22a2ef7a7ad3c0ba5472096b78e4a4e2794a5a191d0f75fe12caf35de710b33\
        5968e48f3c49816547f7f1b4df8d789ac18ae09e200c01b48eafe7fa4536688b21443de67889b9cbe7e903b1a7c07af8\
        2ebbe2da6161932b757852876fb8c72a527a4be62b979ad48d728d4a1d3d0f812a04f79d89b0e047b690f73d8d11f83d\
        442301a8f4fe47363c71717d7a17ff5c18c346e3fff37f747cf434fa7c5dd38f0b0e4cd90da6bc8b9e0912e0066c1beb\
        9c75c7b8820ef449c7294729ac6856b2369eadac46542faf625702dc4a18035ffb021562b337e05a5ff0732679fc855c\
        14769ed9b516fbd79c3ec0c2fa3989e01cc7b24d9d3ae1377a70d5032c8f5cf4c52bc3db67fd6c355ac72481bd216f39\
        c22c02894e3e7ea7e281f22df5d50c2f63d68cdc95c046897880a795e9c12d098762ec85992588348c7d028bf4d1fbfd\
        99d263334e936117c0684e0a331c0656e4feaf9fcd7955de07fc4de32ab692ce69c9b09f69c330274e27bce6225c7b66\
        95a42f021ad19429e3f0a1511d6de6adc64ae155f9e9a225c070378311f3a1ac3788e78c2e3dcfe9b597a4f506c350dd\
        6137aa9df80d7ee0df9adc690e85f48fa02c489884129970e3df74d1b3c57a7a55134b085a39539dec4e44bb576e76ec\
        4e8f3926548dcd510957629ea84a26fec80b8956010b82d7e2843d7e1debf0d2c11832dd7654a2247715f721cc7bc058\
        e38f973a731948fef9ae22fea548cc8107934fb9406119611fd445d5539e305e1fdf72aed4261d9b74e1caf9da233b47\
        f0022f3b504782c9395ad9cb4f569b49747aa23a4ffa7fe0fcabfb34a396f2739d124eda3fe407f67587ec1d26bbaf68\
        e6ab0a4b40ae141d10fb736f02c153238545a3c27699a9e4919a1bc1919fe97df322fd2488df9c8fede9e4f8c096f28c\
        a58a40eca5629c988f5a78ef3e7f3c74fe062dcca1ede55e027e889a15b5697e4dea6ff5fc0277a7a2ad1579fccdb404\
        04ef1404affadba2e5db5eb75a790f37260806556462ad1c0cf09eb15a7a9f9b771041fc9739a6a5fbb535712ddf0838\
        03030063f6b58c6ee4229f31151029d3506af7985a3cdab294d4cc720a8fb7b5b2f579aacd4b4ffcfc1b5b4e30a3afbb\
        acc5276e189312928319c3cd613a870308960b2add3e6754358d3fa116f765438a4755d04a40bc1e27f4f6a29b969fe6\
        b49e4af756180de74f11cca8d7683bb3797d973dd99fc98f7c2addbd9050339ad970a0f3902f91a76169abb6d43131fd\
        c9382e8b219c8585b55056bf3c989385eacdf2f04fdb748319762653b990dcf4c2498a07d1b8e51fb8115ef0867375c5\
        c3f34b087b43f4e6bee377fec8fd41fb9330706bd0e87b55475abbdaad11a8feb5fdab793fe5f1a6a0387019ac20451a\
        cae1610110acd0c4294f7be01ae5e62de049a1bd28fd0153db36513beecd73bd722f684756b4985cff8800c81165931a\
        03c20b241503e47cf6073404403729d497a1a28579c12f9f7d50ba67488c6e32f1242cc67507ef1ec3f9e5d71dda1683\
        148a13f04f46a215112be78b48e369dffd7ba8ff207417ee4601de714904c6a13d3f50e18fb0fc06bb2101e2dae6f970\
        3bdcb41de727f88f6cc8ddada3111f94f52ed1ad98b11dc915f95341d637e95e66a63e31c02cfe1ab0b5e7816a0082c9\
        9d9256bbce668a08ea05dcf769363b1b8973161e4f60a501309cbe26916e9b010ee8acb603926bf942661af690d90fc1\
        007eb200787f8bb5110ed39f14489477435df597a94e06684275b2054233542894d4a66d3ac0d7d5887dd588f5930443\
        c8700fefd2930f5b3a0f6191b5a2b5c69cc21850a460598777bc6939907c87627855c5c65cbd2abb731c0c8f2cf49d86\
        d098c3ece300324d0059e2be9e46855107cbd4bae1265e4686d7d3c08858839b29fd68e0d3eae8cd1434ee56716ebd6d\
        5060e7237c4fe042ecde033627f83c0d161f3c64a852c4a5581ef25d273188de7c8cd9a6e9624441f2c56f55cce6d6af\
        9d0b91d33a266656ad7899fb653864fe0fd9c26b31eec828c67d3f9fcdf3cfbdacdf296259bdd360f0bb8c659c06a5f8\
        959058ef7128d14933927db179ed0aba64d0ce0472ba73a4a8c28a9c1b313432c4808e86c3a6c818996b43158b69773a\
        32035c14a94a141b2e3c43bae2328fcec28ec5878973093fe9edddf27a56a740e03144f29fdbe29967600e7f4b4aae86\
        6d05907fe35c3fb179a3ce381cd61b255a915087236a2f3586116c8cbdf6c9230f1d42beb126b282dc40dadf54a428f5\
        3eec701b53168987dd66bdab38158d6d24496e862e46951888752c04fd7ddd9636e78d6c6cce3f9c0743b0dff427ea46\
        dea39c6470bd8f1497992fabaf5c4f9072d8836f9312bef3f2c5b60ee3a77a5b5c0fc752b66ecf5b8cd78ee792d14ad1\
        2ae7213b921f78910fc516215cdcca7863dd89ee648ca47e9e9807a89987d843382b24a46b6b8ab152993a201ad8002e\
        9843e7d647f1d3282115070effa6800c8c83e4e0245b8c7c6332f4cae30f61ddf42992adb2b593f6d57897a6f09f763c\
        f312f51cae6053f090dea28855f03e823c2a71bc0d33db4137908f16d6dcb823f36deebcf705daf3123ee4f7dde28f2c\
        a1fa9b4e60a16df8118e62e528799f11cdaeba1a78df129d0764f6e9d9fa4bb1c2d07b16396524e28630d6c0fa86078a\
        7dcb7d29e117088b55dade31fd1358654b2c164cedc221f05e497a47d16f73ecb9de5c9f02ac51a0c17e9c7ffad4bdc9\
        700e59f20bf0e4ec42b4f8e0cf822cfc6b84ab82d639bfed6337b5addb64c3822da7c798f47c25e11fa892f5d84c3519\
        27ad15e546243716fed2c258b1d15213391fd264a1da719627fafd8c490e8944752a8625081b298e251645e65257a909\
        4c1938e849afd73e66c3f6bc123065ccf593aec83d354cb8294c1116162a41017e880ff49b9d2270bac6a213fa49ffe3\
        57becb72505af3bc0acdbfb99333b2c2b77d53abcda5aa2dbee3771f2feac1a06ec0fc797c7e0235c0f5edf927e468ae\
        8f81759553d80b7c672319b0d974abdb4efffa506735711d8e724cbe85d0086dcd03676405a87a6bf472dfbcc5ac4c32\
        afb7635929c2ae4085812fe7b5bba146ba8293170eec28f151a73db96fc9598f1513d644fae7f1045e44b834d8cf6ce7\
        175a6f60719f735c7711c204748bc43076b89aa360991ff7893deead93e2677aeeeb4e8c453b3b9723c7c1c41b4049bd\
        2ba7f2805d05615bced73b96ff409951a4ee49a1930b1b2fda9770919d4394905dd4835bffa5f23718a029ebbcf18a5a\
        32a6b9164995502113f3908f47e95506ba4a881489870896e4234eb0c1a1823ef1ec13ba14802933580843505f4e88f0\
        b0aa300435c1a36e40af818c2e7b2839dae62c56ee169485494191a1e12ff999d018147049a6a4560bf82b4b723d5dbe\
        1540ad4caeaebd76e878551e1bfa28fbb3ed5fba862f11e70ce627263e0ea8c55a6c839c53191467254ffc14ce846789\
        38e513b7872f8a83685b8c60db56c6056f63f2a3fc8a1fd421b7ced6449670149a217e110288e00adb182d152e9cd558\
        db67a4a63d0b3310de053bb3074eb5c42f4fb31b7187b1970451aecda0af7b2c982ec9531d3095861941849fe0d8722a\
        54c68a8486735e148efef3100cfb70f4813495026d219054fa152e24153dd21640f1e15582c3942748d602237786b89e\
        cf134d9df914e683ce9ff2beb978adc5c8673aae224c19981a2fed6e30f77bbc6b64d081dd4c4e4a6bcfa7a8fa382600\
        d20f0cb21c4b9451dc782e8afab6229d03dcf97d99390c8d536fa6ec5d4dabeac9284276f711ceff5c6da99ed51200ed\
        050dbafb808bdd8216b65955239ca7354c33e95d380b1a0fb23e8b00e0a2b8b4574c51002876fd76fd4af16f72da924c\
        a7f3382375967710e26250e38790758472758085b43dc35d28c309dfccdefc4e759728372b8d54a26db4ddb971d6746f\
        a59d4ab1713b0cbeba94f8d33d248de77efc6f9a5a87d6d20eb8320f583104551b3d1309642e716e73a46eea2d9e4f59\
        87cc8b51bfc4b8807c28f40bb52ba7906b931915143e57bd96a8293132cf704d5d27aaab8f42e01a15680227f3c1d318\
        fa38afedc040748067d5b8084b8c55a344ed385aad2706ab33635d9de960eabd629119cb3f2921ef397e394f92c5d3d6\
        d21e11581cc198102a22e4ce96793921b8eaca97a3fc24476d2427ae1c61662bf2b9ce4f57b003302396997f1552606a\
        cb580c0155921db3166d23507db9c94789f762e554089d7522edfa9650b1cd62eecd3fc094e47d81b5b2fe68141bede3\
        cc988e34e205e8a523d4002f43ccffc3066fbbe21537dda713ed13fa8183d4d709bbb79492f4ee66d345c89dad865fc5\
        364e16215c87b3f3bd512cc57ad832c37fae8d58169f12d19e54f8f0c3259c3f02fa5ceb4e984405732471131dae5dd5\
        b4c941c9f18a06a3a9e81a2f757f6772cd779bc80ab6c7bd2ee1035858efa4ffc44308a7e75777a487fd1a52845a71dd\
        a2728b0f831feb0106b58158154136a8e53b2bd62c1c893051578e155d6b26059a375109cc653d995aa8e27f69f5958d\
        7632e75b7b6f55398f6694e6c3a1f4b2ca13136a013e4eb343fb206e599043fd2569fa6c5943a01f8a3998206e901251\
        ed27d229998ad60d04ecbc35d62ec1f2f90d5e180093cf49dcb4157a3b6c5bcd2b9d6014012e38abfed802e85e81d22c\
        5a95ba503ea5fedb13f8550999975cfd133ad51975e6adabecd91b0cb2776cb2d03002165c3e3a01db89b49a3a7c3462\
        c5fe8fb699a7c7dc0254cc57f8f0972d62d2064f3ffbf4ed9e2d8e707c26e698bc8bbd82a88b85bf8218db250e81df13\
        e128322c2d2f78bb9f38d43abeb2efb6d3a702a892667e9d9c43cace1fd0dc5d866fffc276bd3ab5eb4b4b1a1b46f0b3\
        54e9e248cf3d4222c447d388f0de57787a52e36ddbc219bce46c7ae51b3b1b3cdd64e8f8cac3a75c159021bee225e801\
        58ac0bfc24a178f6b82ad7be337829ef4713045a1225dea74d012de1708e575d0113511dc89dfdf3d49c293044407c83\
        c72ae37f55ae2507876f7546fdc5e3f1df26294c9f697fc9c1e43ffaadc514c7ae99d25dd437ac8dc0eb9543281e6dc3\
        cd922208dec7c93c061f691bfff277e66d42011968e3e83b270ee79004d3899c5bdc327e45922b7bd716eae48c32938e\
        7fa98cbe9d4464bc072fd38d47ea22d7a1f46900270cb9f2e06fdc04b093dc86615a24eff1826ee3f13c1bcfe991deb8\
        3d94cc7d95eef3e8bfcb2e3867da92c7a8117a63b0d1c797f51136057296d0565f54de5b6a8dae4d90fb282a2f26a402\
        5577a26068e905269ba0ffd73672c1fc7e8567c291af634603f82106cd6981949673d80dd6d63fef392f9062930d1ffd\
        59892d66be7b186b41d6909c61b6089e6c6f4e34fc9662cecf86e975a5eab69e44e08a321b3820d56165415d3312e40e\
        7f3495db9ad96b7589e75d8b248c8390a89a0536290ef82cb094055082ad9677bf0f422abcfd246e4f57f252eeaf662b\
        05ef58724026ce5fde86551660ab0adf581c268626c0968c21898e6addc4cf3493978434fac2a99d52cd5e9be16eb4d7\
        c0fd36ece6fe5329ebf7f3dd596c3524b8b91bb853ba43bc8ff494b78ad6c647520f089d8dd4eed78fb131aefd62b4de\
        7d7875be70f1a1a87b83620cee8c1d3406350140f627a10644293c331bebfa2322483dded1e24c3518acbe4a4d9323e9\
        f8b8c29bc84b8b84ff11231d12c9f8d2c057d07dc83b0de338684c811c80793dfd84d76f28208c2cd1f7f39241d02564\
        1a4122ba8e904b66e40800e75edebc382b2f32d0dc9e7d0b44bd88d99378ac3721b5c3a08f839a2378108aa9f739ef30\
        dd4973e335c717805c3d7d4175cb6b35ccdb5bb759e790bc59287e94e38c552cb46c759a061115703c4f5257b310ab77\
        4f83063d3c467e9ca8f14c7815ca86d5e02f9fe1ea2c5b9da2fb568faec2ace8528be3fc048314b7750faf5ab7bd99db\
        cccca7777529e066700f7ed9aebbbf1277531e9c8dd311d5eb0fd1b76f63c57f0950cf5b113cdd78872ed82516e42b2b\
        ca4b0aba785acadf8b0f33db59aedef05624dcc203cda435235b17cbcf41132121c16055e8e749712bdd6034a3cfc3ad\
        a3c53833d0a76c06fb4985edc92691575a4087185985d68092306668bd95a8c0d7b01f32066e28a2b3e1a2e242b67843\
        4fde9be766ca3df638337806a2916dbf342cfbc812ff81f4874893f05aa544b5";

    const SD1_SK: &str = "93318954799844ed7b9ddb067f45d38eb459ec1d5e77cad591c74607daa38320eeb439bbfffb6482f665b0d4d47d709f\
        399b1658e9390a55fd1d43ca88667605";

    const SD1_MSG: &str = "9e3ba1a2e844013733b46d03a4f4f0c53a64dc474d5e7bb2dcfe065edc890441b4fb8312aa460c9bbef00a5059c54632\
        5e79dce0b1f526224e4be8f5dfbf283e05c7c9ea274f3e17458d3d7381c9fec5f4e61e05c70a097de5ab62e85e5229fb\
        648b1a588a3a187d7fa4ebbb720ccdb034474808ba8dca2020542440cdbdbb3049af7f4e79330c3cefd992912a2ad10a\
        eb2fa61a8372aae4da948c97770756113515e64416b8dfdb61cb7b6571a4b4aceb9b4823cff1462ff49606590e6d076a\
        3e0335ded7bda63353760bcaa19e7ae1ed9b047e7295156bf4bd01bdec33526c951d04eb85a148f01abab9e55c3bedf5\
        53f38c61da9d8742efba801fadc1ed0c5b68058f94ced47afcde1bf9d8042675ddaf7eda3fadd59aac98b9591c44ce36\
        b391ea83b0caa5d1cdcc0faf3833dba9149c637cf7a19e45ebb6593aa0a1470b8e532db3ad3a11412b757bdef3c05106\
        d259fa634f5d8ae14597bdc20cd14749ab0270893aae020fffb3d98183e4dda978650be7eaf20efedd6762b04911f505\
        f7ffc2d169ca6cde41e5555e5c6749a84807d401d63f486dd4da53a68c44f4551135e9cc8c26b04d67e126325fe2d930\
        0eeff53d67073be1cb4ef71a17d3bf6817b540359857973d453b08112013bccbf46a794cac0c0b526b82242363f5886f\
        f347461caecd9b883ba14a7259a663ef725a0fa042b3af5ed2ef0334e0d3df8fae62b883032e26040abc005c6add426e\
        b604f7428437d1accb4a4bd5d1a6453bfeb44f9b151af4699d94d7145f7aa81dc4d4db250fde43fefecd9ef898c498e2\
        d05fd713fa064392290620c835cf796942e3996988169bd5c84aa258ac1e6fbe5c0ce3d9e4eb015e3e643baab30c48a0\
        264a160883f4";

    const SD1_SIG: &str = "4096e05d7112365000fbaebc6e75eaf62d828b10eb033b77f0dafcb4f15a1c012257464c28cdd28f51bc1546e974e2dd\
        57f44f38501bfa51f1085156cca8a74871e9b51ccca9ca4dde3e550318a3eaa074a5f5e8ec77e9aa4544b7ad0f5a247a\
        63ed5eefca33e3a2a17e326c6cee63078fecf8487f2a1a1a0812b762f024ea60442e3709142de1272684a11df42f8fec\
        03df0c4a6114693e39fb32f95a82f580b3138206a588ac8167970c8d88c44ac74ae22c1da959d9969c71b2d22ef13d35\
        0128c146c52600bdb2bbabb4c09071ed9a117ac60c24b0b43f8e43c70e7eefdfa6cbbb69ece6064873efaa203e4c7bb0\
        28801aa839e7ec509b821d6e97597fec69ffb9efa3807df6a338acad510c692b3ad0e537384442678d13b7530fd314e6\
        5c77655888c2f0a77c9229fe59afbbeacb7e2f30d1f6a909f45f4b3a1dae6e18318f7b5ec6fddb7401a0d5f432fec30b\
        df02d78b440f6128057309820f9ed5830bbb9b8c0bb22bc0471db91536842b17d51b7a5db42c844d81cb10af965baf7e\
        58643efb0c48b7660ad1783fabfb1690dd36c91ffe06d73dcf169cae7dc437fedae42423a836e3b8f041bd9c4d01366b\
        96468bd407b40818dd90d4e6e12cab3a421ce6fbb1f19a6b1ffb79cb8e57df222460f0ca5a31e4b76a635ec577d9e9bd\
        4ad80895d749a818a147f1cf543f29274e0dcb97db0f19c8459fcd6d5d9e1eb5422442726e8937dd28807ffd7d333ea6\
        271738bbdf9bd2ebfc59c3e28b728e76360c2eb81a2877f4e404dde40595e5357cbd46311ce8d8505d41ed181444650f\
        65ab06166122bd529841ca8a8187439e27733e4355cc0621666520f36d32e6f85d0c20a423be186205ed288019307887\
        7273cc4f86b93ec331a27c99306ec742e4517daf42305308502debc9aeb44a74a4c77da227c2e7ec639aa370b3e682e3\
        d20a616f054b3e20d31c298bbb617e4170a46eaba67b7255eaf50d0010b81680554c8fddfe2601f1deae809b7af43fd1\
        2c48dd25c8ddcc23bec8001b9f82e59581df6a2171b12952081b4530d39f1073962e88992d98caa2e5d67ac9874dabab\
        a5102fe46994eeab1f921ac6ac5c2646362da121d48c95cce0d39f6552389450d00430624b9b4911489eb874627c9717\
        7f871750c4857453a42dfd9e01d2c2eca70b2ac7fbfeeb1ecedcefb5a73d4eb968c43195c8d2f173fc8ef6e5ab7c3717\
        70d831d04a4e54d1f313c937c5b231462879443190ef5a3a190a0e7a9620f7fec2f5c62bb295c129d58358fa2848c063\
        b7efe9bb7d1254326baad27a55fc523b388d0467458279e6d4c6ab4994f7e3e145dcbe364ed26a4dea4c932fae2fc639\
        6cd23fdcbdddef0fa55d21b68cd8912c38804330fd030c05626070ad2f4ae5bf45e89f8ad3f687acaec019d8c514f1bf\
        9761d5392bd9396c9ac1593fc9861f90623236716bdb3f24d484311b7b43da07dfab54b3395410e3e361718829f02a0f\
        326e6a0be9566ab9250471ce11a33a7d2914eedc6bc9c9d583f319cd04da087e8a7989e15d2eee1f6f5257be20bf61e9\
        15d99106bbf43b9d4d489f6280b2f669d9e550ddd9e15c74621c96b4e464d8d3895d5adc464ce6adbce7cc52de2814fa\
        cf60e61a24a9eb4017d435b49b32a5c44c876c5f3897ce7b1bd54fffd46d5954f5f3efeeeeab1eeafaae529e6b9f5c1e\
        e781f64d87df379ba34cf53f269492f033b3aaa9bcc1123d76bca71eaa570f77de16695b725db96b0a5365314d4769e7\
        71c525bda6f0a5361fe3ca09a645e08faa8c93cfa9aa32ff682a73b679c3e1b763cca31ff1657b8137dea5874edaa255\
        f05be79b5eea4032d4ad8f429c7afbab384848180116343624288c8d3ac607bc13f8451cf9f6707e980d4352f14e14ca\
        afc634c180c5eb5653b2b3f7a0166565ec3ac0b64066df1edc7528a337bc27e41b34cc7fa05a8ea31573ea02b293ee18\
        f5585f4a858123c63f9613a488c8b5706a180b83f4fe0af3b45806a9c98f923cdbd8611f501232f884f632568c5c8d5c\
        fc3ce6a6b48baca5568c8effb9652062696ef7e8fc6eb57044666ba3d43945de1b9475f38bac7408aeed7da86f7b7200\
        8e6a6f6b4af303681aa25c9350b0293299e59da76d92a63db2503e29c060a435bf852a8085f99fd006f3173439e2bec2\
        d3270fce30f5bccae93ae0e9788bcd4f7f22da38bbcb27c3542aafe7e5c863409b3f0d54cd91b0b03195895496e045dc\
        7d2d045d5065cb09cff3dddfb74120ae1121b18d7e7c4ee29f9010981d617ef43a995f7ddf3c85589c6336b811931a91\
        6b61e96fa06927eaaf60164c2cc4aebc3341f854dfa952fff45c1306b992b78c26b74276720578f08f11d713061a1b09\
        ff8cb1b3eca53a423471e97c212a6c0e1c8ad96c0c74fae8e26978d295c7c1670669d1e31b36da495805e920523f639d\
        932eae50398cc8e5cb7cc5c3a905b8c61bc01fc964965b9ef50460a01ace840a40f8af535795c81f2ff7aa0dd28928be\
        35471fdb149d1f1221648928a0c510920ef89be71decfb4706573e5fe71073c9a35e2499b41597b40e386badf08a63e9\
        3ebc6b9a54b8ae46a20157f0af5fe07a759a29d49522f92617289439c6f35ed03a192fe822a2ca0f45b1286724fd3304\
        34b50fc0f17e74595ff022f01c70f3900d54f10a7c3725017982e4afb1fe595137a020cd420597ffc6448b7c65fe6c29\
        17fe6706d07b845e5a5f62ead8842368789ed7cffdb6badea9c3fe53d9ebbeb89d2d22e4adc1b3c4af241ba08ce02685\
        c91888aec90217a1df8089b2c7e49d618eb3264c619ce80a1dd000d065fe4ddea5b4a40f27ac7673be621b01a8d5a8e6\
        226bb324a7cdac3a85da74a5c6e1dc5eb38ec7f6b17e6061cc829a752c0db3da90313610e645e10f0d1d135609a59742\
        e896c288c64230928181ededa4c08d565b8eb42cdbf36ce11f79329af77a75963e2195621d58af3cd5e2ece1aa57bb3c\
        5ae9172e85e27f1784a270c82f30ae6f64ff046d81d82af247521bb7bb1e81d8c8314ad02e755bd6044acceaf024e28e\
        c6771f7ac56abe7bf6b320e2019530a102d0539b51d558b55b2c299ff1ad398b91edad04e1784ff175ab9fd1341e692c\
        27c75f43f12b7b553225889dbe30a3a84df967f205f6008b6538d93bf6cfeb7051e50023972ca98e2cfa00ef450b8698\
        ab02d832882aa4b66850dee958cf0bb4d1ef2764f0c785abca34789144be0459f97ae8642fbe227c5acc7341aa990359\
        a60b0f6e75b2289828a96b6be4b3514ad3457cd7560f2293cefdfc72d5775a270f3d7ff6e89ecfd92cc1447cf6ba2460\
        1df36419b68b49a13afc0606aa8cfeae04800ac5f10d936ebf5047d1556db7d1b34479fd66b18b97caa1eaee00047816\
        5597de12c2e07aabf2543fcf0a79154e9cdd9f6ab7ea803a2f4408e830a13786ac33a18492fb5d9f5271d85f1817ee34\
        f9380eef89647302ea70c0f7e9f9f279892ac77def0416feb476c838df483d421a8476d164784c18f76656aa6bc74a18\
        e9424e304df719749927f1bca893248a1052c3f54e33fbee8462760e74a7e9c18f6c5ba5869e1e046cdfa32ceb6ad723\
        11dca01734f221cb9cf30bc8cc34c85bfa42abeb2aba09d9b3f90abcb11b54626e761e9d0fd4c6fe97e0ab42fd8951fe\
        3ac3d7fa4a9a8a02e95d00d738478d8157b8abcafe4363904b31e6c0b29d2b516963f78dcb59f8450d1aa3122b14c523\
        18c244243bf3199766e56f401818cf58727e015178c4a66971e5f574d01f93730fa38c196363aafa7e071d5d21b04f18\
        5e3b27f5409c8f3bd7ae00f74f4f9e841126310006cc923724c1840e4e9cbae847181b1eae8d7ec6a38d4756eeb46dd9\
        88cb676d182598f933489a219cf3582a599b0aac022b5d8d37c8e5311d196bfdcba7419afc0d99b97a9a12d31ab2a079\
        c4fc800d7db200f23bedb8626896426280ac56b670b22efe45fe2531f573e9f5feea30b169ebdd99b0dc6e32c712fd3f\
        ae6d20cca354ce8b946d36d89da4866fbd93017be246ba7dcc18da83aeff8d75f1edf85d1b328b907b199708aa6c522e\
        8fcfc9c3292dfae2ec2f87fe7ad09039f8db51ee89846e7cbfd2578b1248e779bd39dfcb03b027d3b4f1efafec0907a0\
        7063ac5b4d976512830002758bf40210b2e8dbbf5702687b100595cf22ae29e5c0261c0a1faf46881e0533ce004bf35c\
        752c545244b05e1a25116266882bd5030e6911991a6dd049b73472eb42313ddadf63b27785c344cb9096cee8e0163499\
        f4f10ca5ff319741a9a0db1fd194ba81e0246231a825bae412dc7f70fec41c7722e78ec36fcb7c5afa1897df86deb953\
        f19ee6a3539021f8aaf1e895bd42a32db780e59b3c31e7b14167a9d98f1a446e4b1389f394ba826c66f0e7d770325948\
        cd2e490d72e751d5b78a3c583cab653318ce4dd9b194ce1e89fcff3bab6a7da981c80782ef1cacb76c5a7e894f949ce7\
        a4a0a4b5d494b79dd51094efa092146e3458f7906e5ce5f837ae07c4d9b26b5e11214253f8c874f8a5df3a85068ab383\
        a85a2362d0b4d27bc3fcf4f150e9c9caf77e321b315f266df87b6dfadb3f5a20dfb4c6afafbcde3a697c7d2c75da9c0b\
        64a6328259c43d21aa511822f4f94be35e21c33a1893f7130146b9681fdf50a13012cacda1628a7a2e8e7f0b8c81f01e\
        8f08a6f4ccd2a18267e0c5d75d2114525e1652293322412350013af88e32e709f97c35483950b8351cb7a28845e5bc9d\
        54c25db7ba0bf6309316cdb0334ed6605313956029bce522b8ced0328d4070dd7f344621195a5e7288eaa4d4ac90720e\
        c0070184fe81d69fab8e02f7303c2d7113ead6bbb2306dc817d53997498536fc210c29f010334ca779a842693d1d5cb3\
        27dc5677441bdfdc79a795eaea5784903623f45ea2e94262c8b50a16adbe7321360d32bada5c0733127bbccfe616127f\
        f064b6857ddc574638c08fac45c6c12d7301722dc782682c2f41339f24bb975224a59685e9163ceea13b13dc3b7341ef\
        eccc073eda1debd3fa380be43efedb9ac84a7ecc77ca2070178b0a4068719e5fa6a256b9cf42201f8fd5e1282d649bb9\
        00e1d0989002ea86e8f96246ae28977d134511bb93c5e49e60c44686f0c32da46212eed7718f7841f6d2cfabdd98e8fe\
        c4ebb30983cbc8d7ca45776879bb58766949eae123f5b36d7e752230e4e38ea56059a5ef58808f0f15ae75f91f8bfa7d\
        74ba8dbaf7fbc6d1b8e609e4cccef3f85ee7b70e26a27c14b542339f681afb8fa4fdce4738ab8aac35cec2075b848fa9\
        ee08e8ba86af95a9ba09f63f4749f76b5084c812ad24465a4fb53f394a7296de47b911bdbcc161b312c5159a1b34b593\
        33336934377d2063593ecf9f7241762cb21c5d5d690c7fde20faa685bb01185def56d6a43e06b7ca66b7b4d21deae5ba\
        ac1cdcf108aebc2df6a2fb529671eae78ee323b307af96c335c2fbd87d40d3931aa7d44ad6c244440e9166055f01ee6d\
        cfe9c7b5061d16ce0268d4dafd3c1db40ef381930870bc9aee28afab5dbf83aa17d207fe34798982e8dae57834823efd\
        f31310d79c67c3057b478f78c3dc007a190ecfb349ffa64ede3e6b604a92a2a5e220ec30f6465728e551976188b5cb01\
        48780dd2e49f923ad15a4ad1b492c0b6395b421432907ba5d5dad963060f1450653886483e5255db9878706b4f1f6a94\
        60e324b903b9b96b50b664c996e9351f7d113f0493d353b609f390711d21311b505e3ea3fdc86a93628dad7eb7dcb93d\
        79abe71d9546ae59b2f2435dbfd4b76766749bb76b93680da79a8635a5872644be411cf87ef01ee93f138d65b3b428d8\
        a87efb6ee8d89e067108cf3b67ef53b245fff2210a0ff61e31ea05b316526a57e6b57e63fcf9526c1f3fbc4b2f23402d\
        b2c30ff996ec2ec1e762aca9ca610b6caa30e094f39679e00427c4c6f63f83422325a1d3be44e5dfbec80c1b8ffd128f\
        cad7c8d2c8fbd1d86618c10932e9cb1dc242f70086ff9fa77bdc6103ba6b5f038de4eeb840231f37112a6af38e2f7ca9\
        820cc5236650cfcff5f376686829a7698e6bbd8872fb9317855e2fba045bff2b844726ff66d0591b688b918b96885e48\
        7705dfd9a35a59ab219d9d5749333d78948dc7c54f6c48d8b0314f4f97eefe0528f46c6c1371f2c84ea27e3ef4cd6793\
        638d4cc634cf5d03a8db3971e67a4ceec693e926c6ba2295bb7905ae31882adb2d3f490c1c2aabb39f5e822820413def\
        39c87b3b7a997575ab2e986c2d46ff2d3c4b57619e8ba5ada6002ac90fedf5a4ffa36e082874f569ea4fb377887a28eb\
        b6992ff9046a71b40bda316b443edc8b7be7ed3cddfc82c7b0e14f3a7b26b5eb4cdfdfb0ff86c05c0530e44dbc645a85\
        a809fb0a1e137636580b47dd5e547a70c3b64c1ef0335932627dac5610baffb9d33b1f108fd2bff92acc9c651f253973\
        ad713d961a5e990b862107872777c8ae2375075e19f8908b52ec9f24d9e3ead2eb3427e5ae1e038e5c77f7a3d76130b7\
        f34caac1260fcc77cf01ecbb26704877a3c2b6dfeebbea8b32ad8ee2715bf21807c7f201562293c56ef9352ba26f1308\
        8b7e2705141473bccec4889a31d5be914fc2a0ef5332d6d0d26860d8b9ff76bb0ce013c2a9094adbeec06ffd579b3933\
        84755c06fab2b211bbfe1dc6709f0297471a662853559660109adf546ba0210b100a5b3f56d2560fef19b858c32753e5\
        59832c5b4ef432b21b6f11e6d61cba59d4dc4b7bd71784382134adcf0984ce5da52e0d80a9f0b0c2dc55a4ae8e5b1308\
        2b5298fdb936e1838093a8965038b5dcced29bc45591b7aad8a49f009230852dcb8eb2cc3a6017674316ee4c2d78e909\
        8fadeeccc5fdcc0ed4f9fa8bedee2844c234596574d7878c8f388029df9057e9d870a155082eb82e591bbda0ea5e2f43\
        4505b6970549ac81c434d154696f80a80865a1d5d0705567006e0509a6ccd936ab26126fb54a9cb39a0faaea66da226b\
        2102d3082892eb45b4201092dbc1246fda10b3338991449172d14bd48c24c7164e7a65c602109886008772963155ca72\
        a37081e0dd58e3b696bee7623c37a8d27616d2d7d375a2e037c6d48c6ec97a0cb491b705967ff682090e77caddf57dcf\
        6c160852ada5aaad39d21fc8be11867808d5ccb4e3651d3d40dcc978a9572a418a3f5e82e43bb07cda2a55bd8ed79512\
        70825e6804eb5c25ab604227ef4cb3659af43e208a27f755347d00c778668053e20f90194617fbd43d35aeddf639d792\
        955a4be04d3e8b2e77361632d711f79d6035d15639bc228f2f6f68743c7345c6d67077afc7fa6534afdb2e047736f7e6\
        06d307b0b07bc4df219c12cc3daee3e42c3d64a92983f252efedf9e15fcc0019e53f9078853d52d5f2533a770f0a95cf\
        5c32253044f16af719a2e879ce4e699d1c775335678313446b25b580dd416f937323810587c8896b747dccfceb541fea\
        886da798b2038a78879c03c78a04548bb4785ecafd8cc65a518e7a9eb7b374a89d7e47fb8f05d664d96e25f80a8e7575\
        6720b8533b6acd1d23cdd64bc695bd249c15110438bad52a1102c1d1dcd9ca22eb7ce76cf72dda966c5e4bed33e866e4\
        c95abe601746145c80e817900774354fc0c1bd820616222c6e21e3efa1dc9afdc69d482cd7f1301c0eaaea1ec8ad4c68\
        9970cc27a035b4c9dec68ddb7a5b51b889079ec57ed0389796aea5664fe3e1509139a5e9917349886fe98e4d44c05b6f\
        2512dc172be2ce93bbae927e2e9cb451b4356db613f0c6b384e6dc9a50b78651877a23879e475f4215cb0bb5ef03286a\
        8f1a4af88f292ad73cfb1d5675c464fe861f82edaeadc286c3cf32edeb1b5ff2f87db9fc9344b50d80920ddc253c279b\
        a54cf4602b34188df96d246efe094e01772857831dd867764c8259fae13b4477d61fb4ef15798396c2be45c76085980d\
        0011feeceec83ab12c7548a12a28b4983689053c502b1a3e10d08a29030dd9533379e1a59308b953c4b9523f66f57214\
        2f12d07bd2bfc09e48292aaa2b05d7b1489e924c91e5b0e3539ee731cfc5190b0be5154c87f5b776e1814df955bfccb9\
        40cbd44806f357ac7ea7a04bfd9da4649a311e3796203c3030255707c25b44975dc7ce219319fe0f5cd479492fbd5600\
        ed714df5e83c2e5f53bd0310d561290ecae54b5694260b0901ae61a61cb90bf768b5a6b46b8a05a9467acd1882f29b6d\
        bf4596562dfef7013d60c9772d8eef68844e4e3f1dcb8a0ab52fe867b687cd14ec3d9f0f72191a27b402903e6dc5cded\
        ff1908bd58d4c7676cd01e0ace614d2a05d35e076981da935b98137270a1125daa64fa092e563af8d1410abe7dac2605\
        4764423e45905dcdb324da9b386d1990a17800a8c04b872ece68d37e12ad41ca451e888367b90e7214cf6f9da35c7811\
        b64bf80aece3e13881bda8a3953412835c99e6fcfbdb8f4b0a1691596f8ebbb17ef24a0f6f3f77afdc8b563d2e72fd43\
        7d1cc797ce19b83146860b0126b453fd654c53f6d445734a083a1484de14779e9691ef3992199ccafdc68834ac1ed8a6\
        318d5aff9b503483b5e863b7e9b077f1a936157b2adeb0f4586c0bbcadb860dbf2f9898146580e5e4469ecac62b5ef0e\
        ea8f8bceee2d182dc989d6a29be137d457788b8fdeb18e9baade0928222c9a41829bf04fce0b05eb254887a2026c3744\
        9b0cce6861a4d2128b3fe539908564eeeb76acacf97bb4eb30c73829b543c2e0252bd7bcc81ef2a87262cc333c4e3108\
        c31864e6c8bf684fa047d99ee349f4a34f84900bfc0f8e640c8f3687c6c77ad1a7217b72a4060936dabfd21316d05c5a\
        14b42ad22f539e9d06b8c04187b80b35d8dd39fcdeddb137a9ba54bc18172737545e35871c4586da657822175ab618eb\
        d422cda16ba2d16dd23f7f0c275fe9e0614b4fcd835854e01f9b12aadd42e28e680c88d563dbc3222940d38f457d181a\
        415a66837298fc79cde32db61fe7eae9b8bd14b3e079d93fbd1aa4ff42655c8039c581a11be4c09abb66dfaa09eea059\
        8c4dbc4f21e41fe849123681b3594b908492351352b20f388290366eaf65a07453ab5b611622d3de5bd38b5357ce997c\
        09f13267a0dd967280ecd85811ad0c9d33bbff42421032e1f3342d3fa11464820190c584b50cee63ede4062ce761a326\
        222767d52fbf70af2b778b26e7d3719a47855280cc745be07774284c8b8f054ab06de62c0d6e85f33ce185d00f1088db\
        b7659a4f0641aad8051fa4c6ec431ec62bd9b139dda5f08dcd071d8283985d7ecfc94272d5b919f153d90c79114778aa\
        d728816e623fe92b3eb54d8a162bf3e12b14566662bf7e2339adbec9b1c05655a29543016e0b9959af1c469f7d3ff08a\
        c20d00e441343bf5666049d3fd53998592b5cad8a2ef69d2b30803931e2e382d8c0894393498e20463f9cff4a1207221\
        7be3a2f35a1507bf2c85061608628aa89fe086f20694fef18131e2f43d5fa94125021c239fa12fda846ab4d29c0d887f\
        eca1f7741a77debdab475dc545024bb02c80bb9d1dab2a4b9f2f2d7e039d66512644407a8e432d09ad0f09c113bd3bdd\
        fb60eec5b6b6941a57faad6ee4f3031071807b7fc4de82b5b3517ee6c12d9c35f036f49c89e4ff258c615f52ac1656f3\
        0e59c618ddbacf09b37b9031cba11d9140252fec072d85d078e876479c40a0e7f78ecda2449e03a28e0f632fc6461500\
        fb1b0d1d0725939b5d1ff497cba00c86c1f6e2b2ba6e29e8c13450d2b6edd4278bb72d413c20c01b8e941abe3ec6ffc3\
        831dd28571054ed565df5638d52b52187bc7edb8a3bc968be57f1a705e1b36a85d0702c49d94ab4ffdafcabee66fb741\
        0625284eff2f2324a0a4053de7e5f3d17e35b4208decb71b25d65a0c683ed2d37dc3fe1d23ee1a7d4ad9e1f2cabbe311\
        227d42854e3cf8401bd6a261ca3576d4d04279f2579b434c78e97802726bfb51a5968b5cffed45db670fe8f74b15d61d\
        0b61b7a511f968d219bb69a0e4a1fa5f7ae1a26850e14a4a6412988741280201bc5a42c4787868ee14a24527e42d89c6\
        f4dbe10165cba51f41cb1d1cec0d7bfd79ad7b7780db43e835031c6f759c17819698b644c6a0b8dcf38801732e3bccce\
        33b88902fbad2f575b6db98b72c28bd52522cbe9fdd06d2a4ef55ef69395e25d81dec36c62e5468d6fa5285570c319ba\
        a5a156c4592f28ff33acc45d18f227f85fee8cecdbf40c6c7840be967f16bfe86f1d1dd789d886ac403f7cde2a520294\
        9ad5cb793d4dfaa25a7ee410086e895ea86641089e733eb43421176b1b7fbed3aaa569c2eef1513379ad006bc8d59a36\
        95395660b7624788a49c62d2ce7fd0ae31fabd39e4a71a15e43c3999353b4686c50e194b4dc26b998a0823a8dc3315f8\
        29103c72f7506cc915dc0945514bc1ec1c8c4decdb607a237d40491b5ad59809106213fb08a2b201230a309b88965819\
        65ad74f797004d1832c3a37a35db8cd476de5625ac54a421c5863c94b154acb0384c854268536d773facdfeb2de3dde0\
        d2017967c916af2db7a923ab6a73e6e9aea474859e63ecf89c602379ee558aa65e042e3a775829ceaf86c3f37e519d8a\
        32c73d68a2a6a0f0d2a0e67ae62b5131bcecc80709820d20adb1c589f3f331a6b2c2f51ed6d2758be0f930ce24cdb4c8\
        b0674a43184b56e9cbedc69f3fa6cafbecf7d55bf1f612ff148c5df858f8ecc630cc4f7bc6ebea81334946b6d1db09d3\
        a6d5097ed3a7af8352c54c45c49a197867bf4e522a80f0c891687a9bd628cf68e72988192da823384476e585a4506369\
        1237255ccd5ce92f5c6904ce865a073fdb0fcf99153e33434c24b6b81dd1c8325b9dd0bb41297cba60e6f6eb598dd6ee\
        359bdcae271d3be352d86de9c9767cd4521e85b77478dc46f66a4f5229b72438270035943b029bcf68af693bed41d4ba\
        fb2bc8e5279799a32eb63a205ff3023c4d9dd714d15ef04f615f9bb3a1a692b8ecb40dd0b559ddd10e474f5898605d41\
        3c773832e113d57f385f0e152561667a8de8e237412f20b90ccca2110fc377ee19e9f00a5d30556816af6d31b735fbac\
        df92f30955497777ab3d42ef18860d3fc2c4256631026e8707c81d2710abb32a";

    const SH0_SK: &str = "0e2cddfd31411535c5d86ae438578cd3a6b72e69b60ed51d7327b3c2c4027c0eaa9d275b3c0ad9d8812f06dcd20e0b7e\
        be8a01e81be007445589c6c8bfbeec08";

    const SH0_MSG: &str = "26";

    const SH0_RND: &str = "5d075c215c0e1be4651f2c6c270496b3";

    const SH0_SIG: &str = "d624d84ce8bda17a52161866ab932e6e5852da35c0cf30c6d50edf5a6df6280789891676d562594ab244164d2b8a13ef\
        c70b7f282c4441724a838220abd45bd8ca7524102410ef986e2e86559cd07ab7ae5e52e16a040375f489c6f7cb51fbaa\
        ad65015ae37b115dfba45299cc2ce958999fe77150657f56a347f77ce56018d4c427016f2c14735fa472c468a33ce0a3\
        b266acb82fd92f8bdbab27615947c8637a6457fd06f500b5836291309c05d12b9f03407d35c31795e0087cd35e357c79\
        36261cc1ff743293f0d97322d6352ea3d3d20edfcc8610961c52104390a12e6017ff6918af48a88a4b72013d277a20b5\
        8e486d826b94fb72164bc55240b9833d08413fecdbd014044f5f60244f2462cb9be09f119461868aa8493170548588dc\
        2a50b1acf3150c95a929875bb93de9e3c928fb5415924c2f65008862bb8eadc6a00ca8093662002648cd95868806b9ad\
        124cda35a86711651550f9b07f537b93980d3de56363350e22dce8c63df0c5584c722d651a2fb48e00bf45617bafdba0\
        6ca4be2c99471594e61fc57f1a0d52d1b4530837322915013855866886c006a92b115e61813d46fd892727dc09c856ee\
        d1d5f1fe14f490bfd84043a230d9de5f09c187f515bfd1376af323110b73050fd26503d5c3b5d770ded6c8e618a466b9\
        c2a9b7884f8b026e02c29550f40999d6dd600bd4968b3083876e83720af4f0d9492fc556390c1cd39be3720453cf8992\
        4321ef9767af44ced90e926a3fdedb0226fcf430a42f58a76d11aef647d49f2e4a2b0d123fb6d790ff77fde5fb3d7bc8\
        f8398f847895f82d18a31479a64d147568842f805bddd3ff3888cc5f0d06df0eb3f130c7e3ea5d3147a3d59a11d9ed18\
        005d3103904dbf2ecb4e612b646331b6b69cf69f0a9ebcbbc96aad0a4f5ed86aef54e6116340bb049b0377e6f511d888\
        631dc00b526aeda7c138f40ff3a0c214db9ef5996cc4b4feb30207cf92e8ccd09f7664d9993b39b6e783ed0732ef58ea\
        f65d1c047fbe29011044568984a057d70ff4a4d8c5783ffe5ab83e228f4435bddd8070a4ea47380104b3afebe1a4f17d\
        8b52ac56b860b00e8cbb13f8e1ed2ee999835fc9214a2a944dcbafc7701729944d97ca36bba0bd7ff6c166d781c7b6f2\
        2ff30ecd160c34f1abbff8da8d5aab57bcf2132ae1b4aa68f5c3b2a7d9835d9cc2589ff537caa066318d9b4c6909fb18\
        6c595c96d5b7fe0065bfa44ee4f934dd32f6ad4ccfa72cbd707ca9644f24dde9e0bbc97d225c8e5d5b670bc97fd58c3d\
        2dbac08d34d432e8c8825f119e568de4f65da09a1a2bcc18661a126d54e9d4bbe3a9dfed076d4772345397abe6c69e13\
        a7f35b2bf9ec72e29877e2f057e660199789a7f3bf9368d9756c1a17197ebb1c59f52695187f388e73cb66af3166c4ef\
        c24de2463b5747479b96c84134185477dcbdfdb03c06861e6ba8007f32a917cfe60c37292a001d97692dea6115df1fb0\
        46e87a5e7063fa7d3cbc9990949f4d55450fc27b841ac93945fa14ad5c279ecc8733298e4cf5679f5d94c3a6a456603d\
        707b96a93d83fcf8dbb67778753d27fe4cc437a41c9e30a2a7ef149b207cb85b4cf82396dbbdbbbe94e8c07cad51070f\
        9d2fccbb8054f1a5d103bb4fefd459e8a2a3bfece701df0975bd31c094a1449bcc09f52da20ad13f077c3fc3c716f358\
        aea4ae0065c827890f430e6448cd48e30fc45d4e86e3f2b0903b301b4747600d89ca9ad966b608e57c1ad14e0acb776b\
        78baaef9ecaff928ad2cb660607069f9e2b4ec7bc8288bacc7969fcf37ee89976bc0a32bae44958d075630c15955db6b\
        468bdc92187ac3cc81ffea991c575fa14f5dfb2b96fd6608cdf973a42a5e2c27fee4cb31e81215832df02082c9594a5b\
        4766293f6874154d0799358ccd3133ffe851e68c754827f4cb2aeea5c4be59921114679e216406ff831260a5a98801e7\
        053dec4c6e094bc9fe185bebfcbb8cc57ed3ea838ce5b9f44b191cf8fb5fd664dab09cec794fd2c94a7750ba6ab69b4a\
        67ed5693c52146bbbac48d654edd272afb0e55f316ba53a4418fa317b95c1103af92ff69ed0c6b76a92ee5b1d72fb74f\
        59cd1b9e24736d04fab43870050ddd01803a58e8181bfe65d623c6946b78aedb816a7acc19c3e579c419720d61c11e9c\
        807cb958df3494267d82707a1ddd8c5aa62ee64ef4c4def1e72c9faa02f9fe56d2490ae4ff5941ea96da72fef71d8e46\
        26098604ab018d9cfb21841132f6e017d26809a9effc0de30b975401bd5aa7b3cae5ed7591a6c794c58c92d1196af81a\
        f8e5510d8c79d7ea8aab7bf48e01ba5345f62ccdf2a6a25318b949b7b61a4f4d78be62a472a47d3e23fb4678f4744d9d\
        25d50704f74328037179e2338827f6dd5efaaa65723e87868288196ee8bbdc493e6554dbce45b08eeeffa2450fe9be97\
        43ecceaef16569238e19fe90ae88d437deab26e6176699ce5ec6cee8d9ec317b79f7378dd7a4758865775af8a4cc6adb\
        6ee4f9c948705d8fe31124fb02dce12614dac62ecd15b27e584194e8a7ec21d4fdab2cb01a47d0d1a69fc17b782a012f\
        dcc7487b5a70a8c35f1f36cde61af38795fcc8274db955ac05da2637ad7863ec78579b25d83013231f32bcd9cb2bcd4a\
        86333090930d045958f7b5afa2138360ac23e24788122bce898a98813bf22e6447cdffd7ffbbb1c780ba2118440f4e08\
        77a93ce8c7202dcc38cc3100bd3bb5bee168baf8813cd3e33cd025e75c3388fa076db66a538480ba3b8aee38403e0260\
        94195c3a63639fd6c2b847efc949b5b2024bd67ad19ffdbd15518fbc87abec553965852eeed42a2e913521de1c73eb6e\
        759ba185a577804d03e922aa85c959f47aab2765ae5a1a695b28cbcd8f3794c3950aa33d7d5fb0edccde9ed8d1101deb\
        f172334fe48e33be4f9667a57f2323435ef7f81120b2907138b1ca10654b00f3e901b4cce2db0aecdde2b48d015ef01e\
        05c915bb509f244aaa19f8cfc0ff7cfeac48c997623b0885c7625b1541b91cf03f78f6ce4b6a03b614ba4af52b01b254\
        b2b1ee2fb7918cd4c826690d3bd9f1d9dee3f3a96b989f48361612c4dd51c8e56fd22e8c6acc3ff27df77f9c611d0a8b\
        5242a3c6fd742fe8042db876b0c8e09f48b285799fc8941aadb6da7ad959c6ed2ec1cd18e66218536aae28c98562dcfe\
        495fa04f6f3e4ff080b57f20163247c7e4a9bd07e4a567e147df1ef8accc5c69004101b11ffd2dfe1f085497f337892f\
        14854e74538d4fee21129f16418500e8b843bdc1da07478a56af49252cb1f76585eb7b618f578e38efca74621ca0596b\
        0440320cd69187c1bab21b2a6fe257309d62efce6b423ef7538b3e8a6c2406f540cccbeb7e0c1905191ccd37063afd88\
        ea56d25ff5f77937115889e34b1213c149c085df7b3252f3173e70e1ab4f67051af9e175de5c03fb2815014ba5077ad4\
        2a6e45bfc0c51d252be02e0da97d4bc67f1215555f54eb70803b40fd6cd5c750695f12d948aa105f099ea182bae79e2e\
        3c07dea2bab502f7331c1d25be7d7145c8c31b35ab986e743ab105462482bee89bb75e6a8699f5817080cb999d680637\
        7eb6feed607543a65251012ec44ab4ecab0664f7020bc928125d95756a8996757f5ba805041c4404effd19e33a59bcbb\
        ed124cab56863b78f899b5ad4e8140ee37e0c01adfd64a6ea7f7d681e08fb13dae0075154c53faa302c7d12ff4703c9a\
        b91beca35b2ae9d5ac01ee09acf7be0a327f5bbaf55a3efda9a9424f6a5763b1a2e01fb3d55983239e9e60780b3b9158\
        fbf3e8f72110ed587deb65725b7a803a255c0190f93b190f3df204c995a34336728ccf2e283239bf7d3ccad57c330e56\
        57fe1ac6dad46c5b6a674cdf69469eaca27e3ca271249d2a61ceccca892fd33eaddf55c22051cf3786765259551fae6d\
        2cb8dd7916e258a1473894f7bf01d68aea6c1415bed7f723e50990c59674b2f0533fc49004104813cbf9aa9ca4d3c0d0\
        3f946db690658a2d822062c3ee65821c9ef5728e85977b6039c0b3df59632475345268010723ab7c7c199c09cf852cc1\
        ba6e47b4d61d8b3c02d471c731a3a9f9048c5d6da1b79d28487940f2aa1c3351b418f5820e243d9ea1be69fa99d55306\
        bab4748115bf3c5aa3bb88689815e73d0c08d169ef12143ae4fb1a890dd18ca2905f4b4e6eaaf48ba6bbd2aecf00f47a\
        a31ceca7f7db1b52cc5a66779ce7f2d54c96868e429c9495eea8c3261301836deab69a7dc8ffa38c10f4c7d803406b53\
        005002e03ada74cfbcc8456a2e630dc61933ab8be035e406a1e5d82e509525a219ff7da6a749d67a0dfbbc6978d2db25\
        a0803d2a55d72ff48c7b94305174749759a452a4506985f50a9d48179f0abb1fee6e20861ad3593ebd6663b81c76b992\
        e4d9b481846d19219914f65d4478aea4d460aeac2cbcaabe6eed28d8c1d292c4402acdc363b58305922213b55f91a6f5\
        ac2e63420c636cf76e147d92769e8c020174c82b577dc9e52c4c4c933f9229207af18a2fb4afc92b8920fe8c4ae7c3d1\
        541f60d464f0296ff53b9b98c47ae5b13dbd1b81ad35d71390c7ec1d568558552e439296e6f55023c31b21807319512c\
        403c46f7450f73841c9f6bfba5724aee40728871e4c9607b33998e5ae4c79b97e3c524470bd6c0512005dcc2e90d46fe\
        3bf4062288b6d7e8d73214da75398af38595b5bc53f7a25bbb5229f38983eb9fc9cb208f1a18fb79d8954634ce5fcc50\
        981eea4d9e4daa163eee94e343511a595a37e2f1266fe1b31c7bb5ea8082f52efb3fbfd796ee218f1fbcc2b7a29b181f\
        5b0fdecee52bd7b22c6ab01e01f8369b63d835b2699cb1e54668ac1a64a5d0fffbe46cc5d8f1018a6eed977a38278df5\
        2f5457975f120360f98fa20f6a0441db91acedc1e711bddbc19147c5cc3ad86cc36b5ee1ffff7442aa07bd774334df8b\
        4e55b871161769a4179b8948d17f83eb8bc2c5a202c8221a53724dad60c8f197b31e6a96d3a67a31e0bad1929ea1a27b\
        8654a770c3da53d36feb0ca9596d2079e11380b18a4c78e0f7a69d53bb85e6f3ad0d8fea784cf76e550dddc7c34f8c4d\
        afd1fcc940b69db078709df80f8eede13a1af808f23fc342e175718b8f42113a10394bef7c9022267bcc9f0ec3cade12\
        27e1b0c4264f810e7e82f993cc7ab74ce7d83fd61243045f11954f67f5e3b7ee43d8c90ce5540bfdb0c8445532f09173\
        1a1dfc8361cc59a48d2be73784134e1b96b4813e1e83604f2d06e9d7e65c6578e6199560de0ff39453d4077a15a76bde\
        a838176562dd240abee6fdc48b4e08de6b9834decd4afbd316860ab1aa14ae4100ea5845302876eabd5c6e998748d5df\
        df5e4b4f43d893ab463b501c518e352e929885dc117ef27734f95b23f4ea58d7c48b5ad6a0c67d46bb5d2b4d7887d41e\
        cbcfcd1430d0186295cc1f9503ff29989a5a9f043367ceb142e80446918bf38fdd684dbaa506d1efe1ad7a7d6376a28a\
        17bf956acde08cf2bb105d84c60e6455510d50f3ce514a76ef4681a12abb1a24f19fc14681cb0b7cd1795d6ad555f1a8\
        c7f8ea0b3c304d3476fec1542babd420e3fe3674337748af019c28789cb9a865a895d91c61edabc8d96f7c6a45f09450\
        9e669b030816d08747270d64c669cfc1fc1170187b4ec5414f0d2539f29f155cdaa79b9f5d8f2477e2a41133645b088e\
        e263c121434213acceab059e8a03a41c5c53c3eda6768f874d822c5d087869edac4a486c073b908e2202cb80de842331\
        a66836b4063e6d008e68c84eedc5098cd07f59836cc9a8bc7c7788f40ea8b246dffeb0223be212d238793f6a9efe133c\
        1a01178af232537525f73855123744c10fe1d0bd9e7fba3080c2f5282629e6fae0a86a8c90f4d0234d92ef681196f86f\
        fe0ace95e63de859f8b533405036da104ec61e1179e535d66f43c9af42d515afbd95eb07d6e8c83c56cf368d95432b6d\
        638ad85d6c409aeb35e6220f955609f88b24dfbfcb5549cbace7e899ced9a6edc7135d0c2c15b4c2daa96142a52082c4\
        910fd9b5c4f91949321f9f68ca98903de770802e9c1fea98cb113462f8d6ddab3e5aa3836c35e0ff5d013c468d2ba72c\
        5780de7479bcc97c9d28dcd206d51742eaa402f11c381111a773250c8991e97b824a98ed2879157d31e54d9be5ec5f73\
        ffa7d79040ad5fde53380afdbd296c376cedc1d219099b9bc688273c7e99887d184a537ee3add77987a72c83d4cfe64d\
        b436ec19fc4ba5af4a6653db5963d8170445b592be59eb0657c1dc05f62127a9857a2c7bcd2422368ee241b6016f3267\
        228ceeed212a6b2b6742775b98431ce73816c07e8005ece4ba493d8a3b4eb52cb48a1f458712b12f51aaff1a2893f3e0\
        373b76cb0c19511886f01c7eb8de2d1bd34e065bc38cbd5229d8805b9798f821c058e24510c6c3f5f3f2e657bb5393fa\
        2d4d1b81a0517618e3b7c808ec3c6d64df601ab5e77defe4813eedee2a52bb9996c464950cfee04548b4fd898a89d767\
        90b661115171beeef119d28272436cf99f0790b0fc2a73352996dabcb22c8968ee2d82b1191377a36ea5f6ebda0d98fe\
        c36dde97c5884b8dfa4669d3854b69e9772e0c6a92f0e821ee8b327fc3f7fe8503b3ba7b0097b2658c2ca5a5330c64cb\
        008144c5457c2645587548dcbcdae51af1b4b472dd360cf05f4c4d8f5c6a62e8aea5735844e78b1fe4e7fbf086d3ce43\
        54564f8fa320cfc71296bb89faff1ab21aea72d9869139e6b02e1c64f660669a2edb69d36dda2c67a7c40dbe6f68e982\
        d4be471ce0d1c4d899d305868efa68a7bba11d4d67e2de8c3be87ec71332cc5029639a3a20d7c89e4b9076156af6d7f0\
        03e9f185be77f1b5f92bb59d58a340ca4cc315ad31bdd67cac0e5a490946d22d99a478d1a33e5298ac3136c3c431cf71\
        ee002638706aa24b785f210c5e610f88da8c27877a4735539ae3ee8987db8e873b49a58934be742558184e28977dc059\
        68748ce8e3a0c9760d6acf368369183692bc597c2043104e4163a4cf43dac7f3c958f5791294a81127b4d85b55b966ad\
        90f31e7b388fe48def3f23b8938a818e2d651e2ec8ebd8659b5144a2f8c3a15d1f18ca7a2d4d938fee1de1a1ea810865\
        7a039f04ba819c9717ff4291dc545e947167bffedce9d730560ceb3b3f9cf3ac1bd5048ee4975d0108fa8eb1bf84cf5b\
        d0c93b0d709db05782dc086c9cfe15c81a35f18cc4df6702e17290e454574af8e6084fb63bbda29a6a0a90353097c705\
        f84dd7dfd2e32d0944418994db301f8a0d22d3543e6f812ca700d68361ff5758bcda67c77d15f2e732549a8679efe9be\
        905823a2c42f323493bdd6974b88165a0ffaf8c7461c8b19af75e39465b39a48f6b9df5da08c0770268204cb65e56fb8\
        0d13beeb8de236e9e217df67b2e36a3852ead1c1f52aeae84f6dfbf11e5cf409f4d3b97c9339b385d48478ce4658e853\
        1b4d56664176ea6ea98732728cb584d4b004a96e748db4c1abc377c23a5e49f6e4d7f45321e1545810513c20d9299e66\
        3899f6490d63d07318f1a52a16efe6cf11617593c797bab456124c89e652a854f5d7419ad2a6e5a2782623a91a6ce701\
        03c9f7f6662af9a6196acadb4831c8a29e3089e24140b977ed5ee02efe8ee4028cd5b722c1375fa359dce91a8056d761\
        f8386cff946ccdb0700734d1c9192f780613aa58aa2c3b117ebb69bf1bceecb57bdc908d42dfd6f3847cfc19a97c2556\
        606203b3edf5b8df7b650331899118edb34e43fb3c7b508efade5b3d255c100fe0d4c549a0bcc061062a3b4d5035cd78\
        9a511ad93da738e66c0c5f453215906ac7c1eb8e11132f2990690ad5a312cf0197f6fae9295710eebae7d1b65aabb517\
        45fcbbd0b38a31f6327cdb6705e2f1811e061d8ee01eecb063128c31a137880289d050b0cd51e36dca1818317c8d7b70\
        ff44dc461a6e33f55eb92fc72bf0b95e89a366567f31c6cfd240febead72d822e076d26fe54edb9531ba8742e89e85bc\
        a8df648ccaba2dadc06ce3d8e2a3bbec57575983ece85bdf8b4d7d40321894a96dc37eda0c7c0c7e704f753a9dc79143\
        0b9a4de3d8748f7a5909e53645edc661f63e095b2e28e452a91d6901bd0bfba3d2633d08ac34ac9ca1921dede9765bf2\
        2e3692d3aff13f5ece3d26f5a883aa7c6c054d878d5286018301afc48bd4160a97cb335d3bf521b8a28f07acba5ef8ef\
        9a544f2fa8a62cec62263fed472b99754a1d264fe6934b525d80ffdfc94cb57f960fc4186b27c20d8dd8e9aa98235ff6\
        210a11800a29577ce76660c6674cf585f45188c8563edad62b510f256c5f93058eee8424daf59cf4bd5b303ecd9d2dad\
        b324a9e57f0da39131c456111d1b833bf2d7d49a9782e4c68b8499aa4c01e18afa4032d5b51ef34ef2b95d237d08fc02\
        12f5b03627f147b95f04252d5f4752a0591dee59aa62f49efd960608a345eb11cd016d6c02e9c069364ecf05bae79e87\
        c094b769c2a8d149029a23fd3b5f19b9fbf4cd9e5ab5cc9298331625c23bd7aa21b31dae00a345fc27a970f932eb081f\
        f4bd8244d3075951c18ba2f947a8da8eb1730d9532b79289d7fbc44f1a42c5cb796f9bf7ef9af2379fa8234e9edd8027\
        5cb97d4e2ba5fb83da12f63d26604314683c9eeea7691339d4490c17669e1df0d6ed12b866924fe0b08aa7fd3b5d6bf9\
        eca95ffd8b773f2b419e8547e52f8fdd8281c6ba81bcd875a0371a63ce3b32ed7c19f4e975367c645b8435361b94f772\
        260a40c18dabc431e67ae19d6ac6d18e3ed3666170d39f24031ad7878e44d722d0da6456154baf7b20a0457f4f617281\
        3dc2aa6089cbca4bc00e9170cfe51cfef20d69f06a31c5592c7d103810ee9538eaedb3e9369e8f823fd44e13dabd900e\
        04affbf0d5b176c58ea757fd830757ccba7f9515f0d26b9cfd78587bd488ed47ef4128eb960179d8ed1ea2e9983370c0\
        b4e33222d7d7a90de7083c3ca3054aaee6378e0cd6d626971db3612e078f320428920c8fb85ec5c5a2a56233186f6fd3\
        9387e9b52ae0728017c55c7fd3722582df905086f7546cdf50c3ec5628334b5a3e3ce2575a2ac6ea7801afb778dc2467\
        aa405ed6ffeb9d51a98ed2eb46dc32186a768334776a72d0c487bab7d01ded65d568ef28d732d9d27d2d38f0838e5e29\
        ac9beb5b994d372ccd9e4bc685e4cfa8fbf369834265a149ba4e31901fff209b884d0558ff1393c5ea27b2e2286a58ea\
        91888fa8593c28ebb3d610eb20bb6de5f92297c40b7b09b34b9294220d145e239b9adde32717635ab2ac35445b32e7e5\
        a711ee6207f21f6b4d2dac05df41703dbad4080905a9380dff4ec16015ca75fd8824218cfc5552b7ec0216e9db54cb80\
        45b8fe7ff1b8f8c405219f1142b89ec4b1ae15538d8634a53c228db26099c61726bee2d65f9a5174c7f388cb2696c25d\
        5ce2765b006fafe47f617accfaf4b186f8fb7e3e6127afb260ec857c11039678a80d7b6d9d0f79612056a8fd9bffeef4\
        6aa7ccd721cfb3d4544108db566df11f2ae31ff1411a47a4057cdb67ed22937f964b984f35f2a2613ed14aa40a54564c\
        30987895075980e38070a8738dd17f94ad647dde44095bd8f7e265315248a7566ecaf68fe26166819372b7a7f99aec04\
        f8c19dfaf9ec79f863c4f3b7658c6f333f9c60026b47eb4fc89a5c6de3ed2d56674208bb11f57bab1c2d11544fcd4fb4\
        787e525c2afc97510e7d6267db1aeff3534c9edbc3bcde6b274f0319df3345dffcc58e13645ccde462049d056a8b70b4\
        755e1c2bd8f9b41d8e797323b983caa13d108136d688b525229240859379fd8a011f0385fef9ee58de3ffb413eb4f4a5\
        2ceec81fb2cdd91e286873bab767f9b730c598699a44f6252c7736d0409a6b525f8f4c0daa11d9f3f979dd1592d18a75\
        02e0e0153754a3e08953a26ae9698658b8b07f2a5d593be8787c52b060955db8f074853676a1ba3a23cffa45c6a7a8f3\
        10732b8f37e2af28d6dd55269653f4ad9c22900e8f3eea3431a91d5fe99b0f4312ed16e6ad90d757cccd643d10d05cd8\
        50863c9e046155e32ea3e59a2913288edffcdb292b646b7993ce5972caea0279e594b5e614dc094c365c1d91461ed96a\
        e5afcc7d12a66c023076de8efb49d422b20c4d518435947ff74ebff397fbfec843cf704867479e98c3ef24e103d86e6e\
        d3cce3c9c8a371f16e87049312b49ffa4a20e25fe3e50991a1470eed02add05a39daef903bb474c888d17b26eab4479c\
        d01f151b0b98e9d73f8982bd0d392f9cac326ac80c3d8b0902cf1afd9be0c2a4753c36902444154a21a5e7557ebff5a5\
        cd4ed839d7d751b28fb1090e447fcc7d8072644f6a89ac60d07a85756f3d7cef3c023125b0a49847ce2e74e6e08aebf1\
        c10c10780bc6711bf90d442cd8e66e15bd35c9e581dd1ab0a7fa56eb20e8b78f1d87a656abd0f7481466970960a0067f\
        241ef1dc6622003e0755e158e6e82910c4d275c2c7c942c9746f1f5c13918f7b9aebc978493ac4ff90ff0b236e08ccc7\
        f27fd29bd8260d8bc6da7f2f58cd2a5d6554473dff05306fafaa2e6dfa2b756d806a21f683765635cb6fedbbee3f5ed5\
        66df2b51d0a9bf288a7284cbfad2c82289ceeb7086dd2ff1dfe6e4fc81817976e888555b7b237db8807cd57261b2139d\
        95f48a6915520701734c7439e12a4fea54a7772da0c665f7f2ece8472e164d3849ffc0be2e437e0cd300a23467ab25a1\
        9968a9b11ab55b925a10da3fcbcfe7a1bc9103774d79120f9dd4188ca5917d59714da6d193c4d8b88747ef4cc554079a\
        b44ed97249b4234c75b3c942dedf2e934db81717795360b9588daa7f4c151f42a0eddd563538b8db8e327e3de48ca21a\
        0886a6b5c4cd6b8d3dac67b3011872fee33965f563d27e9e2349dd659e7cbc39cfb64b71928dc3ea11b67f236e9d1267\
        c77fceb6af7392ca4213b0f76731bed15d6174bec50b1a9c44a7d506140d756d84431284ba5162b563e1a680b7a2bd0e\
        1edc2db8bdd15772c33b95c419349d1d5db18fb86d76131d532e6ec1bf63eeabc5da2661990e20dd13bb4e6be918f792\
        9f06b45ddaa37833db978d195e1b37cc68f0399500a98351ce1ad826bb4f2c2a";

    const SE0_SK: &str = "ca58593f2303fb6eaf4784ab999f13da13a87cae95364fb9a5d11bcfb9967396d4e33a6b717c95b9248fba2ecdda072e\
        e8640389b0c5cc723bd07642f59f6357";

    const SE0_MSG: &str = "e7";

    const SE0_CTX: &str = "ebee60c0e22046d478968a115c54ab447b1d8a9407d634da348b1b8659272d1502ae626c7f3a609e3a0072e3db9b8a7f\
        38f5f053f200b14e5bdffa42bf80d4eb7a66ac";

    const SE0_SIG: &str = "6c115b10382a685d0298349f00e7c393eceb8b7bb8811e36b73de2efc69249ab3012ee5f141852e1fc793a044b0d025d\
        2de76bd1b6e9a827b4a6e445825e13b3b3add23e32bf8608ca03015360b3a27963f90618ef75ddd60fafb00208fac2e3\
        f5ec937a97b930c6a44f644f3f91792dc984ee5e5748c5bc183538e9482acf9f8e314172de3336a2fdea051e4284ecbf\
        7d440da64de244b4b059d54349432b17217110f625e46c7b975a09625ef650d32558d64e74081a8c4763fc05090515f5\
        1f9f80578f1287ceececb437661fde6584798e6a5a65dc5896a06b4496429e842d1a4dfc6affa65eb6c1b818596871fd\
        ffbb492de886e6338f8b3437934c7d1b5a9637049c43530c3ff818f20cc1afbd1933fbabbc17b6bc367b0a7e8e6e5ec9\
        120636edf578e067775c4b29325ecc9a540ae4dcba90073f068effac03a42ffeb7d900c16a0d7593e3c9aa00edc33209\
        0bed4e8b8f60e2b30ceb4eb7647d7aaadf3bad599027daa06337ea53d44c621325d60c14ae21c715a59521db5757f68d\
        8697ffb722f839be4ccb9742a1f531540d8352603a6c2f8ce8fbc221cf290f55d9d265818fb113442688b0349651120f\
        d9fd75d434d23e665ad72c4c457bd102e9d3a7e4e43679c3a9f4690b5d4bc9dff05069be4da940ad7e62744f162b986a\
        6b96de0ae5270c962c39b1168b00218aaa5f1daa36ad60e0adade3ae7854cfacfb8dca2557c015e7268ec6887d51b8a5\
        ac242548a37032f6260f1c897d95da7500e5f530d4262b44c9b5c64740c5713647d434bb0a7847d18ee36ed5bbff89dd\
        d4a4cfac5d1c34d9e18602ca799605f21f1104a30bf9180ff07783b9dff380dbcb6a3f2108f109b81d15d3c779f3cab0\
        6d765acc3fdbba70ff084558808c504a4aff4172370ace820403669585a5ec3dd97bc6158d19380c1e50d900407b710f\
        034d60b9e29d78343d03141f109a3f622faaf10a15f122b29edea361b2ec34d479b9c0f55e9311f611e69fc7d00661a6\
        7d617178b406d6f9bbc0c4305b9e194c3bc68ce50f0a13cf53a4634c0cdc3203ab4020bf013e1f5a272617b71dd1ac8a\
        4e10f959d2c583dedc1a06a54fa88ef5c2d4da3e4d06b9313db9bbd62fbabc52cbc3ef97d26df4a93cbc61507428f863\
        9b6ec76ead9ac941bc7dbb40305be753deaa53118f2acdf923dd2c72e04cfc3844c5e69bbd8f38a978e684c87da48048\
        de6632a5d4fe5dc80f30343d196f4880ccea3384dbd2b9a16514c6fc268012ba632bc95f83e089e9f658a88fdfd5e8c2\
        d585c5aff3d97e141ac0a431b582fa17c9e58dd307bdc170c2e7fccf9e04f3e13315c3c3aac5ed5f48554e987fdc5756\
        115dbf10d5bdb5300f2a6b515f6911470ea4acd20172fa351c8bf1d66215342fbcec9e4d859ead38b4d171f7e43f543e\
        19a9823750bfad6fa66b820e1c0f6eef09460c7027f8bacb8f69dddb8a23ac57f05a43f0f35e5f4504bfb0c5084cfdce\
        328e0888bd9f55cb135b906c93427a2408653c2474fca253948768ca170eac91d7ed31895c18c5e75c798adccf61e13f\
        a57e85891dd69a7833e96ee015266c0912a8832d52448b80bcd9d9efa3c10805901e284ef1f6b4b8d76bb283b0a82e6c\
        99b1ac035f9d324f232230cb8fbd962ca43edf18c817e5390a60331fdcbd258a8f98f03cd8e81346441a322eb534668a\
        69b834ca5cf5ac55c0ed55f3175f8c69e0ff00fda02a8876b4301aeabd0c4e84e2b08cc60c54b30e683650205527e453\
        712ebf4cfe73d7513039e6718fba71944fd870d0ce22d09b4b7507b876dfbd40bd2b841b1c52fe5ab88598281c12c1d0\
        970f69228b671babc4310bb8735f7c21d876b5e79fbf2e38325b3dbee37622d5a4b1f1b3a291852a6209ac22221cf053\
        7266dd78b8d697c1af7979888680dd5029f35cb462956bcdd1ee3d7bf1b005ed778e9bc66494d5302bebd6fe12ccfdc3\
        8c4833852b2a1fdafe62b29687f2fc3cc96d5bc5feb154ec6ac6813254ad118ef749b11a9612d478015a3c4713b7440f\
        8b4694fdc82b6be0d9e83c1f6f7348d7cc32c27c5aa82f67b7428d71f542f80b06b4a8f82547d4d2ff1f3a14355f69a1\
        fe9fb969755e3ccc1a8f6eed8cf571fb3d473c52a539e142a6a4d0b89130ca8f57f53e752263265024c1afb6886c7fd8\
        d7e093207fc496e27251515ff3021d82167787b609e55f24d776f5325a90f4b3d6c37b3f8176d3a6f3af2386733de74c\
        21762f3ae158ddad7bb777cc2fdecfe7441011c14afd155d1d7ad74a53f578bc79e0111ab604e83c293dbac290e7b379\
        d56c0748c7713645bb86e519e67bff64c9e5f157b130db7532e99e134d8d618dacea2640d27fe290da514b6937df4e4a\
        af09e66dbd484e55e90160ec7d4825ef183937a9e5a28ceec45323522922245fd92b6f6932273ebffeb61a97254274f6\
        7d83540651a63da457ed8f520dd72321013203789923cbc1aa407132b57e1464a3c39eb0f6397cec703282c6fef1c0d1\
        b1cf451c8e691ca83cb2ce434a97fed2818f3280c8bacf9319abffda4e93fddea0ab454f58597a5443ab287dc76dd78d\
        0a307303fb57bfc088591547eaf2829c07cbc98097bc797fe04ce6de09cc24eb84163cb1bd457a74272ce7c7d05e06da\
        cab2ef1b063125ddbcd47aa359f979b1b9b4475a5080015ed8a0830ee722b0115b7dff0e1bf982c070c47ca694a54f54\
        17aaf1d5d7b26a9eaea9bdee672bea1ff9fdfe29aabf330008da493a3e03b880f49ca1597f697450eb7fbf7475ce5bcd\
        97e823a58aad0faddb63546a4569dea11c4f4b9a11e3abc57b4879bfce1f2a1b291301b69773c411998644940f0218e4\
        ce12c973ad22ef4110a22c6bf0d3e9d0b73ec210515feb914bf618920d5f3474a8a84fde07b07bf1ade239f21d7c0074\
        66ab550b0bbf524ab91bb4281ce5daa725cf6f1fa02abe8161f8c659420bb0b801f4d2d0c7174432e995f1be5a9d9f37\
        75caab2f03fb392431ca1fb7cd9e4a8a07ccd33187b54d68a4c05c27bbe5be4ca635dcc5d9f3085a948235ae75fff79c\
        6e28e88a07a5c931e112c3d449b501232e1eedb589e8fb5f29cb8070953f0a08c83c1072586eb8e1a5aa280e4ce53b01\
        5fcb8c4c420b37df7f637a6717c8673425d1896ab73b2d7ede352986e64ae9010b90ea71bdb25b00791452785096e29a\
        c28f39ca0c738d2d7a5b4f18d94d6e17b089e8297255d27030b82a033c749afa7665b6ba20f451a1359b75a63cd49b59\
        7a732427106f89384d038127bf0f28c065434a91ac59cbf693f8d12541961424aeaf54c4f16a666b379fe0ac57bff690\
        7d9e00c5bc28d9094aeb7ab68d885fcb3a03dcff313cf87367e126ed2fdfbac5d9c1ae54994b8db4a6c4d0a3dbd8210a\
        1e0bf799c6ffffca87a2d62bdc3e27896e900f09511de28d6148b75ac29cbbb69254f3bca1f68b7d08d16572b83b4b6c\
        4873059518dd38c8c59062ccae3dcba48b2e78f7ae8f3690ea749514cf237791afd8e5b3c2f8ef83e7fe9d5f7220b085\
        3fc274d083863ec5cbd290f0e7270c81857324e3f99eb158bbd64c24b48650bd5386c07a0eefc7fa636c1f6b9574006c\
        ebd4ecb3930b0ec495409a9970b25184295fde901376caa1debf98da24d209a4ed0a3c2eee73c71813d7af8c08cbb9d0\
        a7a4ab59476cb9c43bd5c035df2d957fb70922111765c8c37bb3d8640060a8d55e4981d3687c13b5874da9f1063910e1\
        bac862fc80787f0e9c95abfaa8a157795258b29fcf4766126939688ca7d12e0f8badea16c70a9e279c0b7eba5164c83d\
        116cb4fd6cb920b8267c0491ce97ef97b111cf6f4f53072dadc58aa7b1639bbd4e126eba1eb38915068d6ac380aed6cf\
        7e2bdcc62fc1683420471fd53678f0894d7a191b8fbf908be7e6a4d3336d58c799936e7183dba81879a7ef9129b39173\
        f51f9b24b044d71a1b0232dbc1074bf7e507d38500c42f9016686e1dd7d823e0fc6d6f5bba159ef1daa48b0a2287276f\
        81db7da09257bf237e0cbb4a7c7fba68aef18fb1f5a273ce62174b14773bf8d83e4c6c45ef96a633787b0af7e32ec968\
        261464e62728b05e65b6da1094a795b1d7b72faca1f1a5615ef1d3308ff8a576bc0c998ef73099d3e952945829e97d37\
        1deb3ca922073c0afdf356cbd0340fee8de1d43df2a2ce0c854a954d698740587e32d164c85fb22db3948800e0d4c3b9\
        a7e2c263ad21f2990993a151a0d109323e7c84c97bf7fe398856fbf1d0fca3aeed91e837896aa8a874cf05beeea21289\
        6a87c3fc188bfc74d4e3c4a577b6573f382d1b8c1e4a7f19690906709e0c04a2e90efe6378fd2437cb87ca21095ae2bb\
        6d618665b1eb33c7dce5f3654cde9f609955df397b47e2ec2e23f44a999b266eaf67b088f3b313978f67ce3ebadb8d5f\
        e94462957ea3435a813d18259403ff6312498a1ee26df3e436981f411d20bb03d8a6d03944346a6ff7b791963cb138f6\
        c2e450a13a2fe835c5c317858873fd7c69f8af53370bf8e1bd60abd4451550e1daa557f4c4289b4e42f37cd46cc357a0\
        22f6ac2cc4c1f66a557f8f2910aa6b4d69924ae4ab08a2b529ee4f305da148c1126a104ea165a2b8c06b382cb782caf5\
        d63dabe048434a6fe75afe2bfbe90a7d0dedfc57dc2fca915c203071b96caab88394ac9dfb81c8edc4cd810f8ebe4928\
        c8d75b1315b9e2a1cc724bd7c69958697ea5a9f2a25c7310e1367d333370be2fff9b8f02f40b8d53a2160f4525b9029b\
        d596d477a7a8152dfa2f7a89aef4df3df080f3e1bec1f34df5b6ba4e17a3fb059f596bca16efc4a6ef8dfc7b66f4bf01\
        5cf01a5e76420bfbab9dd203b93229c7e09cbcff2c32443f53af202a756df537b8beb9bebc04cb87e1b369e460da6b32\
        f0e7279deff847823550ea7c2cc26bb036fcef0a1e0796e862138619ac321898c3c88ccb09c52d79d0e134ea1979d7ec\
        5f0c91503ba21011f5ed9a4d3f5644144548773dbed608bd79db9f033474c631dd11a8ccde987beaeeda1a12631e33f0\
        51ef55bedb21a23d3fadba44be418d59f84eea5cae73b3f049bdc3f2e7ed651421dc24fec41d031a77a8eb492605709f\
        92a87b969ca0aa592bf7b5627b71c9986535ac5ae6b6a82088fbc630aff081562b7a41282896d87d7f8959e44541050e\
        12fe1fc119e28cdb4a00d851a7791dfaf003b7b1253f7877fae4defd5af272624071a429eac2bd417a22bce8d5f9ba6d\
        215a547a6da7075831bc22f276fdc86f780d12135a266b3aece2a8f4affdfb116425c2f1509e62b9465e03719f5453df\
        9feb6902f10fdf1c84c905889963d4b123ec6d9962245e2b2952edd45416194fe70365dcc6b89ba22b27f7530709b684\
        80b5ccdb600dfaa4ab1125f75c53f459ed309524a0e8028a1002322c8d0ec234fff02d389fc00346b164973efeb334fb\
        f8433dccc0187b3fc14b30933fd2b39cc08c0f9b4db3bf419deedc35ac32b3dd3ad4ea3e19a3bad74ade8e12502c471f\
        8dffdfa0019398e5865403839c7c631aa9b8b6f0180adfe7452d1e920f2a61967fd204f0baf9885b08882ccf27bb5e04\
        642c520b113404c0675e94aaab981188afdc687256ad8f16d0a9bf61c80391fc85a30f4a7b89e7f34d21d5ce3a16f1ae\
        f70dbc14efd715a33b6a0d75d945c0aaf1a44daaef6d1aa8f459a819c178614a21ba145c733d93b77d1b212d109c5056\
        b0fa5da625b0a9550e0ea325df31070526d425e27955f1ebd6b6df5836d430ca73bd8a8795a0bdc354478d79d07b5c24\
        5464f1942de59706f1b58f83e2b0140673565a46ec836844ca353a1f0bbdbb0910cb65d9edfbdc6c58fc265960765c0a\
        6709c05d2e6263e21d1fdcb92b8717d3d96613251408f80a5a15dc37c30ac5e8811fded74fb5d8179145b398c3036dcd\
        ca0580454ad4a7a703b87ab0b241ffa96a98946a744c4fb6a7eb512dcf228509a34be11e8a5f92ad7c51680a4d94dce7\
        7b2d4eaf5edb31506cd0d2ec679fd1424b662f8febeacf39f98c0dae351fe512cf6c42b5c7f26cfd9c0c7519e87dfb33\
        a4e07c6d2b217c9c9d0ebe781bf0096e640106c7319479d838d21a04baa5a39eafa72eb1b0aeea8b4b38c57d39aa765c\
        8a7a36780e35c2b427b0577ee495667fb6c2ef9cbf04d561b8162fac9b2ad6049bebd4713e3b86e8babe7e72ac485827\
        3d4f09fe2d6765e359e3cae9602e53f54c709d0e72eca72f7a238eeac4949a0dd0d49ed4bc39b0188df606f9ab4233e0\
        f2a9c457f4f6be31e165f1559d45b7b7a41c7d27c3afbae570fffdfe1ee4629eb1423dd09d262961428910579f017764\
        2a8232b142e1ea0cb489acba2d0cc613051bdc8d80618e14ebcd1ced271cec337107402a0fb8c52ff099118f8da57b39\
        f544577c9b496a7966cdc8e18802645f14462bd28d41ff1f42e801c65a3d1ed01abc6d71f0ae6d293697aa502b3354db\
        c4c5a5722f53aada58da124b144e990e44082c84dca15c68052c0cd63697f33ef9d8fe30814fbe6c93d7a398030ab6ad\
        b9d1bd94091c0c7baec03c2ca4f6923e9ef92971bd8fc188cd8c9bd9f3990a0bdc7b557970f7c0045b88a9cd8c7c76c0\
        443871d6d32939e47afd10230774d61d127394ef655d1dcdd91882fdefd0385e3b1e473cbad10c15ba04eb2c874df8e0\
        ef2309f535f67e117a55264ff659f90a1f48e1f0161e43562ae9a104d70a1b28d6bb87c6fe230b9fb0c02d2fe32122b4\
        8d197b119fc84741f1b6f7798788e3f7774294eb000fd1f8ad378add3b99f4746a66e255c92ff92219c18227db57b12d\
        e596ea793b286b305057245e9de186bb019638809fe1b6399c6fa58b6cfe13b2a3b954867603f6d864fc9c1efe4fbbd3\
        9af66017e3f19b2c58dd18d9db2e49d5463ed11a56f9f4c87c2a73dd14c2872c09170136137a5406f3161cd664e63d9a\
        fc8fc6e002182d62c7afffd25c4179d917e60d6140211fb45cb88e9fce0e5c34bcacf1c1a503fb2be8af68c9b19bc54f\
        6827fde78baa165bbd3be4bd5564fa1d29952d62a3e0eef16659f82f9fcaa174aff82e5c82178ed4e658e0574db223b3\
        87e326b415d01dfe0b6281feb67709ff4cafe589c955428d41a76e4e4706b8f13258cfbc5ace6073793bae2752b9d345\
        7a9053d3bb250a2c8b08da39faee0457cc6bfad63b1817b2b0e1f099ac8f3ad4726b03dd44a8bd93f00d94237b4cab7d\
        b510df5ccb57da1ccecd701ea9f22b52d50acdb5dc50edcf5654517e67ae198584814343e8b35d4506d88caf5a6f0a69\
        9b9b88e14c94c34ee258efc39da30724b06afde56e91d1241db40c164e308bccc98853bcc99c2744743395cccc46e237\
        25044e6cfde102948209c331a0d0b2aa91239d7351990f22f849c237ee2aeb44960a49f1da6dad29a6b3961f42bf8e9c\
        a777f86277f1b8c5e8d9e6feb666c5f5db730e5b407cb160e0d040b65e97f0cce9d4fcd1cd56b4c7f00f5c7c0647c3e2\
        4fc985ddcfe857833cfd8d97d92cff986b551d9d3396732838c33cf388443bf7495f09d6497b8924967efee4850d15a1\
        3dd3634a9513093c3e47bcc7d85a1320a48b5889cf8aea2248263fdd3ac3df274e981b6621af0f807c69fe7ed9e8a362\
        2d9afe50d90c3d893605066cb2dc533f5898d118a436c694ff80461d4be30e0030d8b20064f6cb85ccd10c9ef659fda5\
        012f87d82cd8cfb93266678b0a5e2006f17c291be6a4b4196ef1315a010e36ae0a9cd266a354db122aa7c70ee6d202dc\
        04623ede5c649da1edd8de7597527f8ce4dc794033bdf40618136105c3b790c7cc65aa0366a54d78a9b377ef5b6a6b17\
        ec95efdc08710195acc1ffcec98deaf1ac8c19830e5859c2fe7188c0b1b7ba7ff59601bbf1e07c04b45bf54289cecd3a\
        710d00a37dabff3a3c79b9fd9a4ed29b30c5d8cca5cdc9f74c5b3f817586d9e5a6e17f9655bf4f71c2d378c49310812b\
        1555ed2a01afb95fd92b6dee67b9e6dd98d74eb45a69c5be8166e6f4040e9a5f71c5c01bc35160c2641b1242ccc47f22\
        e78eefa743ace1fa3fa9afd336b3fd2dca5874db9bcc246053d8567896b377bd332b343f6af0dbb538757b1e98655c96\
        97412bc30d4a2f276b176b39007f2a576584068acea21d27d044ad5e0f32fde964142929ed09015363436b7c4b1c795f\
        ac6a7c97b00e691169d2df261aae8c4ffb44f923bdbaa5f4e9ebd61d2b43d99440f183c8172ba53694d2312fad08a7f2\
        df28d7cc48d65dddbf9295d30da7ec24630ba426253b472ff69aac1b97cbefbf05616d38a2165049ca56af539f152979\
        2913d2a40372b14aa890f3911ef421364935ab4b9f3dc2beff8275cbcd1995884e00821d1ca404b0353766d3675c6669\
        f8fc20d7a09131280608a7c7d17eaa88f0b0f7c5a0202852f37fc0d7fd14941e03917843c475081827e82f85c405df5c\
        91cf3e9a7d9ffb5a16a4e299e00cc7df671ee7174a8f210822c112276b073faa75d202cd1714680c2aa3b8a36dd8050f\
        f23985a304f7827a554e3b201c9221f3da8085275e8bb1d37e8f23f549544089c34680b7d9a3c1c72e16f723f9a72b78\
        a10519a7bd3c234e41866903def223828eadfcecf6843cf901ecff575d580a9e7ff7bfd6e5a84b787d38ae9e5037f718\
        db599e2bd6d3064d8864b21226e7e7fe37654ae691e663a0bb6872f4f8fe845041083cca3ef4b4ca8177441a7ecdb876\
        544af9999e5c237cf2c87cd9c27cc4be0ccbb373898ea61abc6e396809b489794023cf04c914283f4a25c9717e7ab6bb\
        36ba15c0b43527fd607db5ba4d707c1dbb109c8d804a3659d3401445033fd5c54bc69beae88b109f5cdd099e23b2eb04\
        bc9e3980670969735e9fd7d95cda0cac2326384a04894db7c4d05e5210f5644bf0e7b788a4f0e6aabdf0b4e608189e00\
        6fbfb655060923efd3ae78ccd45ae07710b3282e804854d21c1a4098f7c79bfc781e5ecce030c39d039023bf12b98397\
        c1ef88dbfe6771c0af5b2f8a2d91132b4caf5ce511f678fdb37bc92e258cee1a50048bed660b06c2b19eee35cc7d8780\
        6df44a7a91abd90c933020a751dc9a5ca7008d49a84ae43b7e280ddc2ed6edb8b7b205280520da0669caf31bd9990de5\
        a058f780a23af6d6877c58519d8524aeda519739eea73c7094446fc495374d87a49be90eb6e016771a61293f7808c3d2\
        20407930417678c67230c33beaf5efca4b5c7172ca26207ecb444b3c4c33f31a515e7546b9c62009b9e602f1c3e8b0e1\
        a7c3da5cf6fd44485bac639eb54dd158a4b5129d87c82b733d1a2c8c676570956a61b8708bb04e9e26eb58fe0cb0aa78\
        0bec2000c103cdf9528ed2e85cd9dc8ab7bff8836227b3d7698f647e47c05edcd932960c8146684fe915f5e32e3d619e\
        b77a4886407781edc3123b81a8599fa821c64194e69f28ec77f6d91f0bff4bc8908799fd284fa897de5c99cd87a01a22\
        b823223c6c61ac7cd5800f5383236132c06cb2b1605c81c6147cefb11a86277fcb09d57614ac998e8bfb66e378b9fd78\
        d81478810129b18801bbd9262248492fb414b90fa5d1f76647006e785e216710c5e396a2cbdb59382b297bc834c72245\
        260630a9adca1dd851678f0dd01170f6a3ece525bd512a08b23353931cac6da24e3296a8e8c99177a11f01d232317ac3\
        1bd2a44af0d8203227c88e79549dfce4df56c21cc40ece090b79de97e359e38a68e4959fa7ba289a5b3d442e082d35a5\
        c5ab2ca415d385850ec867d15052df9e2d228dc9164fdf932fc64a87834fd21264f79d67e18f5a7d2f7c2323216de338\
        44ca04c977a4f4de455c6888dc436988299906109c3d11621cbb122818424940ff86ed43fb16fed24a9c6ad8c4d24bb2\
        3e2d71f94ecc0b145129d33367d165e18861e87fd702967031bb0b8bd49047f6a29cc2fd78136f15afef2e2d55d86809\
        8d0cef0e2a098b02de6da09807690df304a14eb85ad6cd1f2b5c47c001cc4a5cf940998563b67a7861a833a97330e25b\
        dd077c195ab154dd596780ee83bfd5d0686c8a21e3fdbce7921b790d5c26015e911985794089c3273dd2ba8d6499a396\
        d28af06797d4bbb32435009fb7b7a07ccadacc09224b8fa49d6a18d99968de27f1cb7885ea7c30bdb6aae7f73582d689\
        73c40c76d22a5a0f36651685e128dbe82b14279a38fbc0167330f2a5da77832f71173d2b3aa109f19b1e508b95ca55a9\
        f37eefb36b436488d7ea6760497ae06c3c257ecceb6f1ab4920e6e23cc2ab9dbad4f70edf679566eb286a16a571b6e0f\
        78404faf8ffda260c6a4d0716dcef590c38b11839aa5e0cc29522191785ef0a7244d670baf57031ddc7cae47beabf767\
        20b9ec589c79c33306845ff85448f0cb93c50670d358e3e2acb3c5195f7e7de0fd5f3570b5c6bb2883b31b0c9ed6ffa0\
        3754923747f139b4b489335ad9c7ec1e75890c427a8c60bbae806ff6810db1a1970ef47098dbb947f14dec406c359122\
        3a16c168c46027eafb884b90a1b5026848fab23ccb811d16c3d012cf00870831dcf2bbbbeb28cb430a57996d87cc699e\
        784419fda8fd59efcb443d5b61dd6a121b2cdaee222edcacc75caf7ef9bde4fae4bcc1767f0f30ac95b39b93f7d72c85\
        1639840b777fcad8755ccc509f1f3c4c4b6d76fd575ddd2a67543256068cf5049d8e96b66f6f7cc9108499cbbfb97b72\
        33fbf3f7d9ed3354bae907e1f0a1058d4efc1f454305cec8b128a736146ee90b4e2ed07d1dca4a4b96322d408f5ace0a\
        496c4a599f2ffb74bbe5f25797b558d4e0253f8c5b88d0f0da82b25ba1c36da59e5e1c86c4fdc542c5a38ce8be433755\
        ed439df64ba5a9110a294235296654ea6cd985c9d967212d1437d553491f253d370d71dd71e250edd20ec4970b8a9fcd\
        54d9a78a1f2be422266c3778aa26962b42269ee9ba9ce690ac74f386ae6c3fde063aecb2da4af49e04daeb9f4b6dba0d\
        b64bb1948dff94a24b0b9eecbfcb79bcbb53f970dc2817a91ab6bce1bbced8bb1981ddc2271f5368873cd23b10f0ff1c\
        206e9ec7f54fb59e32fe662dc13011ea467172c9a1799bdf55e8f46493b29e08bbad13dae9c670dae6bb74c1e8bfb05c\
        fc86e0791ed01c1475a6dd698e4d854582845694a7ba6f395f4d789c1a151504";

    const SVP_PK: &str = "d0f2848f94f96a4bba3970db00fcce21cd81d10ec9f79ae66814eb8d60b3c67f";

    const SVP_MSG: &str = "d5d968c134267df07f004570374aaea1d7c7847e93bc15b6fc24a33993bff74ca285da4e38524a3f24809b2c2821e13d\
        58a5d14d6b98aab027a1147e65a2701a2d6e9218880647a915ef163e6c3d5710a309db04d924ba349e62547ffb5f2e3b\
        be07698032844634a9ab7225cd48127c200fde94dd2e2296eec49dcf3af0548815e3867fb97820819db933fcbba9f93b\
        318f7050e8431f448722f95206e4eddca72ecec683440b9160c6d8fd73a9b9e717a3b328cdfbb6e3aa0ac3c409804875\
        b6a6a5749010dee5b73d4b9f27c94e4be702d34e59a4834da35fd76229c3ceab65ffc6c1f5a1eaebf10ccd51485a4381\
        6ced88d82cae757d689a167bfb";

    const SVP_SIG: &str = "858139d8c8a5a5af9cf56961f0c8eb6c541eca67d57850a462519e6c6089c18337d69d1ff42c51d3ed5a42378e432595\
        51065f0361843fb8253e661cbc145ba0f038db1b422f940da1819a9694a5a82006175302868efb2e071a894b56c74f20\
        c6e20e045e32231f2cd34730b66da2786354d61ef1dcf771519a7a2c4648121f6977acfca56375e1b96fafb03ed7f129\
        2aa62c8f61f8d5a1424b5865f627c03594f9135a0de4b1a64f74a34aadef97e931c4efa7f68ff088b16cec19bf378c54\
        7e019d91f4c0362382c346016482a664bc5f1772bec95309b82abf05734f1661160f0a26523aae0835074dd5d635fc52\
        351bc5a6aaf4f3954fc0852e2ce650d97351741aeedacf1e657ff887d4a9946518b4246485af8315fa0c8c6882b4656b\
        ae2566aabea0a9f3a8b53f205dde6059bfa6105d988e6a23f2385e5608ae470096c068a64cb09d5a2ac0eab35ce3cb00\
        4aa83c35387624755661eef7c217da6eb2ab2f49264f6acca3a5f7f9dd2f9101e073a4c30c64517603f6fcd4759c186a\
        86a7fdad9c8b4d646e4cbba3959bd6683387c7c369faeeb9e40669fd5818aede64bc25079e2501a9d87ba95b3a9c539e\
        99bb1acdb387933bcb1e52159d6c0faa2260756a2c59afeee725467303751b7cc00d1b069fe30e5e0fdbe0165c2e8793\
        aae3410b7e75f7cc24d2e1ce0073e82e3995a4e8726d0648533d82f0440d0af91a2901a527d1c02c2ac41c9329425a1f\
        097a43e818569f89154de845a2876dbac27666ddea5ddce8fbcd6993d7264084df8a4474db9ba52400195c6a9f43235c\
        fdf3cd1fe1d252568bddc1d655fdd4c8663bb38e05bbc605870789797cb93713bff5c980ec709bd773a2a4d90b06b4eb\
        6512da10531a0629afa7d6a52dbf2776d283377d16112e2cc3a7e6b9806e54eca39aafcf8ea024ea92c8e332d1d3ec99\
        a879e3f980c3aa86ef0b8bd52469e948781c219b1b1a28861b4f223f88b1cdb0e6c0d4e2c723f44cd1947f8fd5134729\
        f55402162e7c71971193616959d5c0b7ccdca868e9fc8804c54bc15ceea33be67baf55b0350e309570648b878b5a2a37\
        4cb56f02b2633663e2343baa7efc9782294f8d8495031db4b1100bfb13f4287ee1805058d4bb64fa69a614f3c6acef19\
        246f0d7fcecb19b96e62bc9ca33dfb447a7b689f8ea706fe4ace9b04e5c684af94cd81e54ddd4cdeba534a6a8f7c080c\
        17fa3922a2e16d5556621432e815c1e2551a8f7d836e18647ca3c2fb3c0fb08b42d96778ef0e967ea4f45da959572b3a\
        5cd0290b56b25c3a76d8c41e5e64e08e3a5496ff4ea8efc890dc0ac5ad9e25d445a56bb11fb6a8382c52bad1dd7d6eba\
        3a7736aff89872c4727ecd436b9275a8ff7d11aea84aac01aa44907c1e7fea77f9db15ef3e23129614b5b77f4374e408\
        77fb3119539fe6c9ff2a19788ac247099889aa5167a9d8db14429e491b9f16b886685406f00173333e1078eb2fd8cfc6\
        0cd6f9e2d2aee6b10c222f490c5d7682df030292e67ab22b8ec7fb1bf087f806d38667d6c2d61d6bcbbc8f7681e5a83d\
        5d62ebf0889fb595819b5c22ece5e3518f1716ad3d714d520e1dbad1109764123dfdd3310d907b917c69b39638d45cc5\
        2df9051ed3509be0e51c1744dbb7b2de4da30c6bee21c29ca443062f2223fd1bc6668bf6672c097e53f00c1b7d0e3dd5\
        ac226e874620a121b3273a95739ba3720b8a9bc1cde14c1f0646c1ac5c8b0124d243af50f1eb3603461005478d9edd61\
        c3cce14fa40c8c7def65ee71edeccdc97ec8164fe10f28fc99c765fb26a765e543ebe39ca375161899decab3395f52a8\
        906db1e0b4089a811a1e372fd5f580efc5805f4e851acb9319942b29edcbba6f77d96dd476d20989f6f21cc499279eeb\
        a67bf48fe574c041a9b341ad24308d06620386a003f8b5f1b6ba32789273f8bd4904a5e020a61f4b876805d408b5210a\
        c8bb8d99d263c87f6cf949af65d4af71e072e4624f0c325bbfe9eb4db079db0391a32743d1f8ced7dc6439322220ae8b\
        3764cc3d3ce233c6176fc961457f572d2e2c0e1c86217b14809e200fc6182ba04e98cae2c9e85378d10d4107c7642579\
        d2f2422bc6afc65f670a832af60f643a6f3184ff8513441f1f56bcb627e5c1b8b5b5515c47c35831d7bfc9ccecf56c4d\
        3c3c0ea0ca250fc158cab80725e24052c50472a81527fbbadafefa9e34a920599977136be73d85982b9a8800885bd3bd\
        ae4868e052fc45a6d0b0e944c45c73742ddc072921f2f9af2efc49e29c2e279f4ec08df8dbcf841c4128aa2c87ec5572\
        ba807befbc7fe173d1eb6efd8043557ded7d1b8471e74777b963bc2492ad0b7318fc917036a0c6fe2bd996af51f0e710\
        b7ded85f1ca34d34bf4b49a8f8fc024bf63f0db65b0cb91626dec68bedd8b78eaf04000fab3107ee0e372dff39c28bdc\
        662afe8f7e266e20ee04099ead336b465ad0d0f62f061925879a76fa3439a96418628e30ef341482d79674aa8a76e195\
        d498de717923c37e10588dd76fcaec404fbaeabeaf8505673fe615ecb921b1d700316cfc4539403a1a6bd4bffbfaa4da\
        3f9ca087bd829744f13d4d9aee6149a18eeb0893204a802d3a38cb345efb2615399ce6c373c18e4022c8afded6f5e8c1\
        0d1025aec08f5de555d038718e0b91c87e89bedd3acc2cf1e5cf7e4566e462ab9e326dc83712894c2d0fa183b0983193\
        3f4b0be8ec2e062e53c8a1c13d039ce653f847869f309186814a449e5b245c052d82071add3aef91f092678fbc5d7dd6\
        655ae380c4a3c4e629e84232bddad7d2a843bc58da09e3c622cdd4ebbc2994f2f72dd4f51dc08c962e366ec5fe6a3fb3\
        0c35f893ff2891ab498f11ad2709e59ab361e86eca7a314e3794e7d0a3316f1279f1a73eefb015cda2eb555a3b9d29d5\
        941a1baa3220eae6f02945cabda31df995b7b1cc3c31dd95fb7ccb5f861c04d0d1606357db828aa87a784a9ca37713cd\
        3491c3457b05d1f9c4067324d688e4920bbc42558687445d57aaa33c888673c9d01feaf840b76ee6e50a106bf634f162\
        3927bb8df773342c982513200caa89bc17c47e9ada1b5849c759f3067c6bab0e29e4c57655fcde4d0334adb7f4731fce\
        3eac4acd17438d35ed1853bb0db3b834c718fca711ed6d0e53b566a4f464520d9f3e5aa8708eed3b9d8bb8222592e75d\
        30d19756e8db1621ffe8e43c056fab31320ca8728a612ff8d565a6ab56478e60fa3bc6e6fe63446c04199cd46c755c94\
        bdae59665d645326c53213f4eaa9f4d4d8f3dbac76d3d6a64d52e206777112dcc0ac8c4cdf368adc122618d667563932\
        b200e1e0d3131efbc59183f8cc9dca814fa6cc9f95440eb3c4d33e6202fd88b7c513333b0cf49cd718eacda6b4ab5e98\
        748fb216cdce82bea63edb8a24ec817875ff24bc365986964f60231ca60d35e552bfe75fa281c42ee0dfc6d7735bf760\
        78c211ea95e5a2728576db65fa5192375438eccdec780046267e166ad3625bad5dae89bb96de2a473a5ae6f02ea6866a\
        eb3b1d3742b4502ff87b8bc58c3ac760ad5fd475236a890ca96ba222d1b4e6f971fb69cb73a25c2f14d5145b4123bbc4\
        eaf4376b1818d17397e926a5317431e5651c73a3b8aa1aca2bbf64fee09ed4118117c7d267d97daada5e89584f4e1a24\
        18cbc503beecdf754e65e56a887ab0b33aa3d12fe3157d710381a4e1b11383cbb4d86f80edb5b2e21f602c847adabf3c\
        35db6a86c3fc0a579f87891f5f874beed998a2f9ea98833cde8276ace8a2ed2af108d775692dbe8f322f0f71660c4859\
        1c48085940c815cf19b84b7f108938acb588c5315f5ef004a886da161de4caa7cc02b85107c0decabb47694cc4c2bfb8\
        31d2860690424b9e5232af386faca5b576353d5774ee7ef12fd92512a08d4165042401498a15d3edad3e7666e64c4d00\
        80adec56061fbaaad481c3652c49bdcc8d1b445e27c4e0fccab944ae4e24edd70654bbd7f63fdb47f357f2aaab5473f9\
        ab8acde7924bf908e82dc63793da4988d1975cdc10edf8663aeba60d0e567555cbe1ea8774cae3a0aa073d190e78c82c\
        2fa09647baf77f0c2b02b389c497cd111651c65dbbaf8f7053a52d77d86ed12f2ae639da247cd8554e5a3dde67126894\
        3824a754e83a566c43e1cd517dddfde1c0a489a5af076a9dbac9ee314fc752a6673777cfaf23dac3125c84c7188d37fe\
        069b0014e2b5938db5c623e3f1c86f34ffe765ca3277f94f1944aec4f542463190a0e7767e4a121fcd09ad0545ac712e\
        39a98a0761b53f7351f55ea75233534a83599d0f42135c5be95ae0b120b7208c5479fee340471513c08ec0b064dcf83e\
        d50b12118a917696969d5afcd6472d2ab6b56b06f92a56e20d43d9e1baa7a8566ef56602d763900074c6d332619d6e47\
        901b9f7bdd77434143b727b7d0ec489d78265151da553b1e1ce3e50e6f46887db841aabee652522fcecc8672b5049e80\
        e0fe8699b8a50e48351a418378166c454d8d0f32e4f5a013b00d62dc9c222c1bd219d59d59b6e445b196609d32cb0602\
        ae3a6f74c64c0f8f16e5630c11cdd04c3a2bcf38ae00ffb935d8d10694e26e5947eac781835663f924d5e8c8c74a23a6\
        4646a75a0ff7a59a0bb33e91507414e39618bfa52f69502d90bb2fbbaa8ef7df0d4380cd813bafaf84188cbe04c55c4e\
        1b5ab06419665dde3a057ebc6faaf8e7a26e51d97186b1c370ab7621bb7a82ba1332847bdc04912fadda47edd9d626ab\
        57057c2bc3d4e4ae3d53883af160d761a23b6b08df64438de66e7017dac47f7ba568eb0a4e331bfda8bc965562e413b4\
        f6f5cb4c734a09050ae67797387bc03cd6291adaa45de0674bc195f2a23469a4316db8b19d1d426e5c0a8c10661e6d41\
        2727e66d8120bbdf4e567bd26bafc37d2a1c14c38dbcb7afd665a1a151ada07136f134e21fc4e8c1f31a340cce9f4e1d\
        cca9d5b5d3ce7da44073fcf1583170c721e3102739489b53d5d9920ad30ca1aa21b0c787298c8ce18a0b18a38733f43c\
        6cc08775b336fc54ba8c6a1e1e3099d84996d4d15bce653e3202dabeb6603e745a74689a56b35283e9cb2666bb8e6924\
        ac575811f5134a75afef4d9584dea7c991c350bea68f2c9b9d42e781be224cdac06316f35a53f8b5b4b55c94884e9177\
        04acaf3454b80c1015a4013cf492935ae3814582dac9b841257cfb6a38cdcf144749dc74cde5841661fb5e297d45f70f\
        ca1277919953b2becee276ae86b64101b623babb4a05e3a145d6d0cfd4f9a0dd3546e45d06e698a1d99ba3acc6e2b34e\
        2649f095956938b6db8913e0acd8aff90bbc02d10ba12397b1d48af648a1252fb2f163e89c73c267b48d8f7b5d8d1645\
        c9da5ecf1722ff0116c55515b0428bab2c89dafbcc1881db748590a703967b590f6325c13334a6c8e7d6026d7751fba2\
        db85797c503d055ebb15af50331b6865b71a2cf1a50c1151d71591455cf734e85aa3fe5f7719caf8c6082b240d6ea189\
        9bbcaee6942882db196b299c23eaa89d06f8b97357dec2c22e6dd385f52ab8a992dde4d3ec69195c408696920af9e52f\
        e9731f9d8bf2f1a7fbf32e837a522661d916867488b57def2723c018503b9e9e165245d351ebda7ed5f8c32a201bf9a2\
        dec6c55c4b9ba565800b367e9530d6c5087aaff3d35640d98e2543b216c66dcc8fc4c2b602db2dd9ca1d5c7cc696a5c3\
        d2ccedab787fbe8ed1a48ef245214d4a7dfcac1ffff4bfd0963b912d32fac745530a14ff605d011a1a9f7a2fafd1ba19\
        4049cb5058c4f0160b4d38149c951859836ac1a32a2d4d779077a22592d9393e16a0934662f58e8b9217799a443af497\
        bae8ea997cb182a5c88e7026064d02ee1257dfc83dc4c3472a941ba43e7ab3d3124019edce3eaee41b378ecf89b6ab17\
        9005d7b7906d6383689f1ed663c5b1d9852450bb6ab12769c886394ad6808c9fb58054086befc7a590524e98ab46299a\
        2b7e3e4d5f8218f08ce5ec4b6b812829fb77edd7ba1f06737f70a52d0b495b809d4ae64c9b1e4e5a4891d96f43ce62c7\
        45011d881d882687d445b417659e2a23d27a46087b5592b4236153ab1f32c6ca8bff77c653c3e74cac03942c3612849a\
        a792446818bb1aea2d2dcf6cb3f6d62c21bb7745a47fb586fcb54f5d333903b57502ac90fa049ba20387e30a588b5aa6\
        abad41b3c4759d3223d775e1fd72bd9bd09b475b2099ca967ec32fd5e1cf89102f1cbbb6352294acf7502281aa043072\
        668c2ca9b6f5b5f9c4d9264acef78caf5748498cabbbe0de8c7394258089b5109fe682c6c1895027cc21013a63325714\
        a442cd32c1eb95e9951f95332a81fe2e4c2c6914865c91493bca2284e99225a048dc6101a61a54ae076e997d497e4fbe\
        6f4673c3ac9265613831dc44a03ce05bba52b487d43e206f555e9ca973e873d4d9bfda796c4e26881052d8dc47892d32\
        13b30835eb0da817bcf3c7e8c11eb246c50fd0763dfd8a34312804346cdf8216473db5203bacf7e6aa048b3545ac3e37\
        86c992ac7dc729b40704b3f6adcd4372232c2dc56f164eef16479cfd0819501c25297482a796c3382d81cbcb5a6c5caa\
        e03ccf2dec03da4f2ff35b72a36e5b67048fece3f1ecd0a51e3ccf3fdf9098f3baf29b0d4735a4b892cc0e49168b15d1\
        f4bcf92b93b6b8a1a8292dc0aaddaf65e382bb73d8f81fa55f7997ba219aeb5642e10ea5db5ddfedc8d9265a357732e4\
        b2c1968e997e1e1694b070759bee00595fb667f611c698575b8a9fb83b03585057d122a16be78373af53d6bb4fa18f64\
        c8741bf5c1af5221a91783058225177cc3b8a9fb58eeb04d4f9c274a6b05fce3a0d559524ad19eee8732794fc8608ab4\
        4c25d21a93ea0d0e236bf9c1de0b760e1f939a4e4ec366e619e4e7c0255b87946bc52c6d3ba420b21729b5df16c0bfeb\
        b3c979112e7288a78691a74064deb185877ad284cb307ac253836fef5281bbf27e54862dee193194df0a7c7ef0af12b5\
        8687b70cb0e1d42983a4341f7488953548b91eb7d15060e28ad6dbe777d7cc4e57516f7f71dc3931dfc58ab4cf5e9343\
        a5219ea0a62e88c9c4221bd95c4e56d89de2b092f6941c3051024f10d7b65c807643cfad9febc5be8fc440a02bd0d38a\
        fcb3eb7335ae3906cc65ecf45699e18f129b52e0fa2e3256a46c9c52d97b953b74f53df0151cd2ccf7a89180dd90bd37\
        d843983a8f3e8efc452b4fafc1d37798cebc91281f425289215420c86ba080cefe6c55b360be779a6368ac38b62f2e79\
        69ae357319ac5f25b382debb35e10d73548675d7ab28246040613d7af21ab2c9ffeb18b03bc384b094b561748e6876ff\
        abbb8b43e65b3f3c10ef009be3724fca0dd71b707ab252db98871912a5dab34f0e967aa03f01cb5a5e74ef00fc0fb966\
        c60fb04eb5f742f008f8e14220eb335d237bd2e59d783b45f7b15019d68951d5319b4b3767a81ec0a7567a2937c291d7\
        bcc2036174c9203bba52c29bc3049281bffa193c72765be0bbea305fa46950e7ab024b141b3a7880432f1dd56b85ca92\
        f9f9d8dad0a2bb3ec219262508efa9baf95dc05b5b0707222a7e1df47bcd79b3f2203086681a743a51b30113b92b9944\
        7474112cb1e0fb1bf17cdd26d85c6985d15a5db4af2c11f900c2f645aa52dc5a913d75d1413fc0eed001ce2a79ecb198\
        cb35759fe4f3c37bfdb1c550123ea0300bd2fe814ec42b086a5f47e131b66bdfbbd375493ac472e4e0efe11407ddb398\
        4fce749bc3d6140f55efbb36bceff6fd7108c426c41ffaa66aa7baee779b3cd4c91f8be93c265c9872c7877731f99fcd\
        a76471b0a144dfc25589b16f53776b8a1bc0aa2c6e6d6c2ead75f8bd39a58cfeb838a3e136fe37f813e0d0e220cb245c\
        1480bfaa6fd0dca4ad5f4475cea1e8636df86fa1c615f7d3eb2750028a241ee7cea8b0f86befe96b6dadb42a7a761057\
        77f845c4982f08957889e54fc05dc24ec0f68694d3ce85f926f41c2d55faf5bfdff4bdabad47739f3461e788b7d40578\
        126864e4105ffbadac98f2af5a67ae123b0e85335f5f34bfe2e20e2a60e8ec780bb02609b36da29040cc96e0d49b09c4\
        7a986401fd71bd7d5d5de5e318379ff38983970a1507667f56b351216be80c2d0a2b7ee0d9d98ea19fec2634943577d7\
        e8366b01c7fed107cd584741bb9ad1fceb3a61486508fb37840fe277b82b7ad250472236274b083f871b359c9b1c0639\
        c1eaaba1bde27fd2d296370800aea94e52cfdf01cecf8c56130014cefbc0c9ee329033e8a9ab53e22269e3617136301b\
        1a73bc957d700b6263971b083bea080befd4b4935cd349e6b002ce32ba8150a236e7e3185640f7cf252ce5d44c62ee11\
        df82179696faa2936ed3279e84b2f62091c0f1a0c7b9ece540fc3f3e5ed549cc10ff1461f49190284ec804ea6b307932\
        04ccc6952fc29cd4779f2526026e928403d38511f2402ae71d9c2c3b86c1b563362af3e978dbdbaa6863b03ea3003d0d\
        6a650859bebedf7afc486f3ea3a808cf66bcffd6e7fce6ad6e88394e7b8285e0530d0f89271dee6a739640cf1a9d7646\
        38792a57582776eed1a8abd7a20ca23f2d5968dc84f2c6833186fb63cae7f13dfda65c63e6385d44b65e2fb44c7e8a1e\
        468343b255323cf4124784e1d054aa7606515ffa7f3254b5b351d2a6bf84473935601e765d751667de1da996d2e87373\
        ccfd23fa20c17f4bb1515ac1a65c9351c9751c032887785d12a6342435159851ba6e3366e41c9ea0b59915c2696c8aa5\
        9e9f3d55448417576c0f30a27ece7db85799bb9d7e599f73bb6e279eb751af8d106ee3348408e1ef43b8a60a0382718d\
        d65b73d9ad6a0c383ba42731d686e57bb58c5205b0982e346de065482359673cc2646ae40242d6efa91ceff932c874af\
        e82297659a3c4b1c749e11d0ef1cb9c2750f94160f25a23ab3ba3b186487cefc4e41ff6913e3a16206ab426a55da9fe6\
        dc14b7add4db40318682036c17d3ec7955d1edc7711981cdaa727bef1c357fc44441a824493d1b99d4206a8a5ed1f39c\
        7063d715a12e8a02de4b224e16ad8c991130566655cff312b376b467972e7fa0c67fd23781c450778d72e5663e27b8d3\
        7136774f8b95bbab10c0fee2158ad5a834d9f0ba7db8c764554a2ae44d696af09be135d64d7e62f8f83de72befbab6ab\
        f06302f5fd81f1cad5289c845cb81891708b7d3f14875783b1b62ade4568f0e15c4ab41bfbeec77ed5c75efa78b4f0cc\
        60191eb341deeb543a12a53c064b223d51a27ccd33edcb7153d76850305424a95942cc933b3b2bc0d9e10f3108d2d17e\
        000bd4bc789983b9e46aaf0c0ccb9b368ff24ccb7215a8db2defb01c4436c9a6c301c2d5b6c0a6124f3aae5c4046a99d\
        318b40b31226cbf574de808164ab3ede9af800cf2df23a6fb073e53d911174d0734689cf5fa4150773abbc59f42b3d05\
        5ed0419e29fac3837d2245e29b76446f9eb836a52ed251270b23356c1c12cc3bf773c8cfd635cf990c266906a7868ff8\
        9005f203d5ebe5417be74cf8b079736f166abaf4d6e37ee35813698e1e4f1bdc972b5583a154eb39c7f57b19ed85ffba\
        e5a26b7c13fa06b1a197a471dbb88af711167eabfe41ee66bf45f276de1efca6c0567d0faa1019c4a4df23dd0d342a16\
        b1527eb88a582ac2cc55f57b0bd9a6e311fb8e762456b395f625740aae490689564cef21449a1d971fb22a26d6c6dc55\
        4f21de2092c4398d75178bb8963c9ba73151a55f31af18688140d2591e1b5db24eead9ae1ab84a9a577567aadceb5819\
        ff3ce051ce9d41d17669f7c7c7384ce7b102db1148c2e5b21a43087bbb6bae665b3bbb7db0573458b7563841789125a8\
        c621f389c86a122a90e5c093c1e60ce37b6c3891b20d8dde80479f30a080c12587984f67f4c633f1ff69fbd3f4b201ea\
        a8d1cc36307e879a96f58a280365d42ee91a124ef1c8dd5e397d98cfb0b79dee7a61c48761a15982653ebbe3845fa870\
        f5e325ab3a8b9bd1d9d95bf08aedbd2946d3f9267994a152b26e7efb2f90c2b6e36535cd93a420357b515333181783fc\
        ed0224d95d1f995db63902df75af0a280863ad473e36603b989ee9f13843b250ec6a3a2d843d24060811cab628bcc399\
        478dae172c556672be7cc0e49247d391ef7046621746d93b51542aa1513828bf775ce1cd32ad96081a3337ccf5e0ff38\
        956336d1541bd428241dc09ad62046f68f3dbbc9e61992b255050ad5ee6621e52306d67fc54deaab3d51950d385dcec8\
        fe44918e3d29fdaf538edb6ebd0a9adb6ce41b692b5c5cd314bef4a18b6cd56acaecd8a71eff368be6b7731653b755b1\
        c24a92b7bda84cc3656ee1517d0e28e2331372d53368a69789bcd2905e4f7f53ec6be84725ee935f6de5911692b43800\
        699e4f21507467820c3cb5aebaaeb00fa31349b1403a9fda7db6e9ac5076fd74b66a3acfcc645cdc5753dd74eecec9d1\
        e64c0c6057c90980efb3d6aab9d48e49493e960db275f55bcdbc16bf558f85a1337573e47065bd2a1d6d955a89a6de58\
        45ee8a734e7d8a3ca18b2df65a4847c9723941184fa9f2c866f0cfdca8ed7aa7a6e463b06523760510838c7bf5638dbe\
        a584ee426385ca3844d285b5909bf6ae0624f9ab72a5825c4e8dcb28c8c93768ab83829c760d2b5e4cf170315fbd2ae5\
        f3a580ccd3805810c24b41679cf8a465f956c57f5f1601342cc905106883f030ac7a3f92892452ffa55d0773662645c2\
        f36b6c1974d8bb7c1bc5bbde554b9bcfee55953147a0cd3dc38ea34833488c96bef1dbc219ac87bf65e95a42c6f61f68\
        5c7167cc3b5c8b35aaa19b594135b6d54d9fc0fd6ee9621475f57bf0a01a21a61864a1020aed0bd59795b35c9be583b3\
        9d5fa1cacff7c465f025e66858596368cb628bb7558f9b0b413361f1e701092110d7e1c3b244e17ebb05e3a20c5934f0\
        677b38f907aea38e842d808a78cce9a82bdccf3ef54f26ec9e2b471f5bde6e998ddc41c5e8612912c10d04594d0a8a41\
        94ebbd6e2fb69512c0a0290efcc7e5280a73a29780c494f536de515d822ddd8ec0924e5caa85521b4ff9bb9aeba9c15b\
        ee18f0f8a35cc0b4258c98ff4bee89407fab92f587f9f339fbe511ab0e9fa33b";

    const SVF_PK: &str = "7db2e8059f27e3788976e4f0059a2b31971d6481e3889877b14e59a0df9e45ba";

    const SVF_MSG: &str = "42ac42fd81356c3f3750aa6664d983ccec50bc2f4e0fe41995442b50898484a88007b5664b23ba0a461f643f667e7de7\
        6d8eb2761a3367f8138d213c3fb25e9b8f11e4e2c1f15a9ec7d662b507f7a7b6806b02e82014ba64ea7758a5c282e1a9\
        d56b360e34fd537077d28ad597516f6b33e3be215b3407c61f18df1462d17152acfa067762da993e8c5e1c27dada7dc9\
        8cba7734d48da3dbe299e8cd3cdfcf93fa65af151afb25aa1792aeff0fea5f08e61cf431656cb85c1021728884b0d13b\
        5d2c123ae364e580ecdca08ce9b4fd55216d7e0d1b2cc00da09279007c1186b81f98b30d408175652a0f5e257959ef89\
        22ef9a0b69f0d4113952bc58c910904a011ae5d83d1f45bb78e8feef3ef95f5deb43100c5c88d20571f12c853dee4d28\
        fe9c1fd9b6dacc33fcf6943bf6450266d8fa4617398fe721f49cb30a5241b20c23f53441603857325a499c44a9c6a125\
        fb7fc7f0fb711e33dd7f110d0d277c983a3d02976afee69fea428857c2c5a005aac031cfdaed4a268c9f3f46d74174e2\
        a05e094acc4be52d4fa2dd4597aad21dc5e94f81091df74488cee3502c3541c7871f0195e266eff9423bedd131d3f46f\
        ef6b7b1908fc02a2f4ecb0bb4428683d730e198c1ac2894103577e0bc0eb30398a27789572b5d5a1ab1c586ca8f250c0\
        47aebc620c7e976800eecfde9daebf4c5858ad95e8b0eb3070250bb22b8a2fd2361cba8037899237bd61455de546c6b6\
        cf83f6d7c487dc012ff3eb9eb655c9454cb42564648ecf4f30721cc5b11a245cc4c107f4d07b865b801e0f06d8c3aada\
        27f67809a28a78d678c6534be25d203efac461602ff13cc4bdc7eedd65471684bdff22d1581e20252237e60c4044236f\
        fc754eee4767da4ac7d128c2b09b0d5ed3948f05cc1cb349b3a9c8093b0496e68a9f7973a6e9184d05efee0c68d3ceeb\
        402110d62bad0e76e8f5d860b4df39b6dd90967f874e80e36bbab3da939c3f8b097ce974ba7477201e00c226cd8408b9\
        c981a8a75ed8682a96cb4ba2ce2c76ab1ba5e4bc9902388638f557ef7916afb65d82060a475a30ed398277f2faaf1676\
        ef3b3c7c3a653bd08bef028fc6a1ad0dbe4552e4a266e658211e22d4d2c4763b841d9026236dfcaf66a9702db3520c5b\
        574ab671eb9a94806160ea3614a279fc1db5e1d2fd045775b73d7f36e748b80c5536764cc094f166f08d2a7be2b3ede5\
        e057766c5e6192ce977705dc00840e8cdbccea01885a54942240348fd2eeecbc197fbbf5d594d83f38fea6152813a625\
        1dfd6acf6f06659b4d4c0037a1cbcd3d8d2defa7aa2b8a469c5908edf5a1e02278d65b9f2c79e90927652160da759841\
        ec9cb708361efb789d964959108d016eacdbac3a0db9da443625c6a5a427dce5b2197bf7108cfe2410685907be202fee\
        0bc588b75a4b5a6894c79534430be1f69e07793f7b0c343493078568226e0bcc5a0ab1851e7bed2b58f70344c1922c95\
        d07b76caec89f8bc4ba7324877b35f980b57c670a1b17214d165c974c97fdbc64ffd1b81061723217a5337918fbf9121\
        6ccdc39d587c93ebfd7ce10fab730f8238c20708d4cb65cff41fec349d7091b27574e8d90214885705f04d6ce6184066\
        87d4022072079554a6c5b1e1d398db4be8c728ecda97563ae379106a200c94a600bfcd79bb7a7a9d60c270584f6cd016\
        5a6e787bbe4126554dbe9aeca4f617171e004da3af36b96142e62d00eca4f87e65b4603723b3a74e627caf75dbbc848e\
        c35dfd48ea36cabba59b2e659089d1fd3376a92984da741c4838da79f25ffc714bbe89bea12cf40fdde51197cff0863c\
        f6a2d5d82ecf4c4d1c9f74de45a8a1b733fe5517c6c89f094ed7f9d02790bbbd1720229317306fa1d54f87413542e7d6\
        b639288bad9e5d1936ec089e71219ca3e1aa212d7f57f15c8903b523e1d5f556766af2c4349c68384da2ea088cf9a48a\
        7369172b995d41a8fd5c2715d6aabb20f4949815ab0f0cf8d5ba8ac0ffeeb8b1198ccd9df6eaeb0e7f9dd440953df3d8\
        63eaf745abbd1640060e15856bc145d29dbc53ca821f0bebda43d3c2501307eb40f68145c0566e6c5650bc02d6c65152\
        5f24539c2933cee52fb89b192a6d90c310eb4bbd13a5f7f0597dfe51043aa3755dfd2fe1d617d78bb395eab846c8e955\
        a1c13c793bae508f062ab400be827b1a70e2e114c232844c65866c6435fd1b0d7ebdd37f5413583f11f2135b643d121f\
        fa20b562d567137441908d93ee61821986193ed1a1753a2544b77cd6a6c5ddf31a5ac5b716a127bc8e75f58e399cf68d\
        c8ba2142302d79c0d7cb03fc24a1ea361fc730e5ef4bd3a75b6efe1b3511f148b4a07791fcfdba4b3fb502ea48832b8c\
        912aa02ae4ab2d404b1d3feb78b975dab54c7f4f2e7b60bff115901d8b1ec49b5a76d5aaeba79434efa60c5cbcac60cf\
        d28e090d1e850366d58bd179e01de6577afb97d8894868bf5a9ed431e2354bc28e703a72763e97f24e5ef25466eed3c4\
        d8ee92076eee400d007f4cb67852c4c7df3767b3e1bf460c0306c7c955683ea6544d83a6fd2af9f6231b31bd4b9af815\
        2848bca59527115c95903267e46429323d97507167ec109cdcfddaf21bdc9c356eab2e7e9b7c3ea5beeb930dc7d5f3fe\
        0e4d9ae7d067c156c65821d3cdcf48299df93dd863377fd77f21d82943d6f4fdd0a8c263053a2fab8392b51a54bdc696\
        15d7e4bcd3c3a7d0b0a021ff1345e97c72759194665d0182b6119b0a083077a120eb6f2d526773623c29c107bce5bd1f\
        9cbe4acb5fe782840437244626e3f971a7dee4d065863abd41f07be8e106b9da58c2ee02a11e7f05bbd4b38d24b452b8\
        12a20d75bf15e18bc0eceadfec3d58b8c448fb799b0c14b453a4e54711faa92bd068263abe7d23533b8a0eb6d3d3a9a1\
        1bc487cee0222038ddcbf3e2681d15cea2beb295de747c4c17db9cbc44f28046874e6427c94cea82fd05ae3ac93a2fd7\
        4653a8531a30ef7feb511bcaa51e3e8c06bc1d97f45c214b11cdc6cef4689d32a641da837e8603a4e55883ea97fb4fc3\
        d3a2a3676dd51820d627da1ed5d5d86f3bb2c6f5e1122faa238a6d0d7df872eceb9ba3ccd8d9e56d37bc95ae30272f53\
        6501e309e83b5e776f7c40524250dd6cd50b4604283d701fbcae3140899e2664ddaf5d5a6547f7319fcb0a49f8a21b68\
        fc1f4c578b0d03c35b4851df6dfe4279c538f45eb9da8c2162d2112b00cc680d8d9e3fcc18eb9dd20e1634f1695904b1\
        f60b1560b0a9073ceb644329df11d9903aba3971b03984da99a407c0167786a5fbf13cda5ca2c8c610ef069cc6367716\
        d74b69f0ffffa333e571037870172cf10109605727b0dba3aa3870546d6a4c9d1d78d8426988af5b49638b374573ff81\
        44730613d4948eaf8ed378ae5aec9771a948eb6f987065081d34ecb660697622e7cb4004dbf6e509e870b3cf90cc8f35\
        19eba0bc96e64c8477e209ba9e771f41a2097bea22b15d4a048156e5f5ddeb27ee8a2d80aa182c63b563b53940ea8a3e\
        55a8ac7bf47dc0476b4bd4c24902e82d1b49a429b675ea4e856f68e2f8c995d944a0e7de0a067093b3e3f59467b1d31e\
        46ae02d5c4cfdf3d86b7826410732a61e03c731c202edb1d1f69f895b3710607d47956222a7516b7bd080ce62490fcab\
        78a9066eb8a8979cd02d4ada869c46939ea6f50d1fa20be6aa2cc5b7cbac4a6a437e32f904a4aeca8675c5365bc1e382\
        c0d8936ffa402aaaa30b1267721d129663a69c6a1e066c3116ef4d494daef1bd9337d5dd42ae10dfe9510071d6c4b9d3\
        bf13e44c7e77b995b6d61d0a2013fba37ce92c2bf0d1a948f31ae2d89b220734fa6d5d49526da6bf63c5afecf603facb\
        299c93def9b4401c5c37ba25371c5a65c2140e1adf254010c725e031ee067fad4019f5f688ca4909883c6e927d6de543\
        f69ef276b13ae41f931ca842bdc859cbca38931c605104b48bc055c444d32c70679dfa48d149e5d33656488c7fd4c9de\
        00b366a9de4de1f0e6c3c0970e1a75dba8281687a75a7f30e171694142ea784b5864debaafd5987e25a1a2507ac744a0\
        978a76f8202142df6d157f76cb069288143b5f53ba0c661f2036a9e93aec4661e73547d4738d86b7b799c615f4b8b5ce\
        8adc3dc0282cd5df5fea85a7d9f979342b742e80d41c6551fb887f90ebc60aa5dd82e3b32171d516b61bf1d9df823f37\
        2ab2dcff5e92516d905e32fe438cfa51c364291830a3e707738d13258af6b02e86c21ce617cd0a079b1357087948a3c9\
        417ccf8fb1c5f94699f3cc689aec81e867ac46e6553ccd93f4dbde2aea80fb40f6ad120cde17dbcca97223e461ffe27a\
        3e4289758899775389aea78c92a3b9bcd82d687d67c02bf021cf80cd9056419c6771cea43dd46e5e2a79cc0908fc9c2a\
        40b33ba29c4aec0ce6c749f6f8a2cd55b8b0892fcef96f14d004c753cc12b76bc679705dacfa4df1a09c9dade83e63f2\
        cd991bc06862a3b010e89ce93b8da8847431355b959aefd470f19172a980fc6ded03e075962c9dfbd405f79bcebde232\
        0e472de4ac51f5ad0fb2ed055e78b507846ba71ebfb7cca216e2ac8a48fe875df7efeb5f8780d89521a02d63cfb4dd81\
        903f9a551bd922f9a7b56585e6174e3c16bcb93cfa45471ec1c2f8e2b173587c6793a2963a9d1ab02be5a5cf9e9a581a\
        83ded72830451432d6d5f3368a4edf4c84041f3e31d11bede4ea810f781df3b4f9833090c0dd8086d1d468558bff9aad\
        f51dec924e519db46f9705b0cce6073e2b7f3525fbd46971966e8fce858a85ea9a4df57f5c1e332ea82c652a4e16f561\
        a3eee011ea35faeb9d48b1828045e0d5c254c7c147aa2d0b901f5af6bf06b947f010146660483f610e3d29892ac44e03\
        232531085ee571b854405929960928c7d2dc46cf4903fbf35d25a6b962824cea49f1ffe8cd8c2437df5e6a5b3b9d87b5\
        f68c0b77ae98f5220eff94821c5016bf9b95c61ebe1f53dd53f5673e2609f2f2a8c3097841e87f100fbe082169772c46\
        9d90642e8f2f7800054d5f2ea905e11620fefa4997b35000c3564d371f592bb3231044072013f1a20ca02c91e842675d\
        f5287a952b4f57e198854180d285a131df48701063d63e9b942599ee95e88504d71fbcc08b0afc9420a7de5fae85c8a5\
        8fc17a6e473e";

    const SVF_SIG: &str = "fa7837c5ebec7b39ce1abc204c4bf067d75ece91fc33988608ffb0249fe011bc34865ad1d9a3845d30064731423386db\
        82324281578020b7966ba9006f2e65e3e3b439e5b52e847993a0fe74a259b44e01ee27cef132de0afc9ab28d47e528a6\
        7ed892d0609817c4878b96ee05ed650d278f2028127102a8ca3eceb5f90f764076cb5be227d3b0b6f4533ab72b03b10d\
        e88755b6a309b3e246dd7591865980e2b45ac085f18771d4225037eaf65357dc88502b867e6983c47a0f25d29d330154\
        95fb446ca4cca1dc7282a00bb7806a2397da7c957d448380fa3154b36616dcbcc6e246c43a56ad230ecd8b7e6e83ff2f\
        64973829d7625f88fe5b73f87bbffc606c4a77a06a60fc77a98a3ee5f806ca348595c3ee37952627cb87565f7bd894fa\
        c8d5d6b7b5396c9e8c3bc12b588e54baca8ac77512ca0a0d659b366d7f3b5c485abfcae85cfee9f6ec1ddb1b0bd99c3c\
        922eb15d6391f0e964e7465b3000acefe565e4990de35077e20065c74921e6c8f930a930c11f867b5bc340ffcba3c757\
        db805aca7b65a4f0949181e22d50669fecb51358fafd2b179286fbbf7594c6cea252b08e21dd1432f2653953ad431283\
        78ebb3b6b50413ea8b2c8fd09cc1bb75a032c5feed88b4b03f22a034fa9c0a0dc27fba4a5e8c2bce9da8df2290198667\
        1f8479607f60e85513cd65efc1c1078b1f17990f30d6c5fce25b37a014a2cc148379852531b41ac76bd1de46dac8682a\
        8bf51928103255cb7a55a8c47e52e0cc8b0755087f1ff4adae8cb1091f9e7e58a50f8c639225489f4aa0d6a7904bc434\
        71327a5adaa4274c902c8b755ffafa26de85062a84a9e121a4fcc03ddff66b0701aecd90ea72d34755f06de781a4ae5b\
        f86dc1a07eacd27141d0295a7c90cf02f18552d675f20ac69d71063d5ddd1cf1fa92b461e80b03fd030cc49a06df36a2\
        ff12ef8e4f1cc051ef09c227a3a8063423ecac8c4c71415e4f6bd40eb65e4376a9541c300049a186ddcae41301fc5d4e\
        62a750cb30510f4020e05706577ecc10d40257b65d87b66bc81019661ae1df6ea49ea75d4463464b6bf4844db5f23627\
        350734b915195d71e3ab86dfa9f5389e878ed1270c93cb7b5819e37e5122f77e8e09ffe938fa27f8baa78dfd3b6f0340\
        4459391cca308d3133b2a1e6ed3c621db2763aefff8ab036834d63fa8c0c56ed90bdbbc66f44572ec4b07778558dad39\
        4d04f1aedf70efc9e810ea1d5324d558baad5fc3abbfe1a0904a800604e93df07d680897bb4c27effa555fe275b60f14\
        1f710aab048dada7e0d01d7e591c21b03b7f664ce5f70baea3c40ffca8b72f2f5f44699764cb6d6c9cffaf96c48376a5\
        3b79c7b8634b55a276029e23ab4b17b96013a10d85b28d4603049e6e40603e056fe6fc3f0499e3229007e171f62ab209\
        f4c3a3237a35f96f12e9636d1e4d4f697870c05cf08da379f58c7559104b5ab1c14b726dd089ba16c1db47bf7accd074\
        c0c20e4cca73e8fb16cc7f21bda40150175d14bffcacca297ffda9188b9275cdd6da22e9498105d3f73a8e4d8b432b13\
        9d34c5d6bd990a574a5cf11d3956a31ce8409b7490a20d157bab8c70e6f8914fb8f56c0add97ed03ce8021a3cccd25ac\
        21c2e4fda4f4ef7164e877f82f2459abfa4952b457bbc0f6a676570fbd94fc821bd7f05ffcb970eca91ccd9a7cb1e499\
        94191d01154af3d7d5c2f19cafc7ca23e46345f775d1d42f98cd5280b7fa2fa540ee1374212d382874bcf01be8005306\
        8f275d879a64241a66759fbde02fd0afec50e0da4704c2bee14d442a5d72897ad65c58d37da838d7d7dae3267c86e866\
        89b5c994eed52d5bca1e8647072972a72b6dd61030a7665e5dfaa6e0b13fc1cee8b941d515a114a6cc3738025ee88e43\
        6a11e394c33a92c7bd37c57ef987b03f60259b7f091e8a8d14285075674b4f7f4e0bf85e62147763af86c3b6d4f39aef\
        8edc2fcd9e69130676a6e0b4d61fb066b3ff2526fde7b1344abbc815cb1b10bac50748d37ce4d2dc7a7618eb5ea0193e\
        6d18657d21fc81a52665e71a043d7293fd3146662535b7f160e0dd8c87bf54113d9c69450384dd30929e0c4d03772f18\
        23a32f0ae8b5fcc2c1d8fbef140178ed399662769ce740e722c39089637fae57456e4b8332d9d8588f7a67ad04f5a031\
        99b671406d601287aae769432a97597019bee1dbfe2d0f9826f48996b58f079ce2dcdbf1e077f0210acd90fd7b775376\
        0b50be1e753ed659b9b5763a71306b4a6462d6a511fde73fb856ee8022f386d6a543e9b43fa2c4661128c155dd787597\
        dbb2278abc4cc31b376c611358ed6ad6faadfb18fa3f09eb4e64a9d07e52565f0ea2a644252470c70b532dcf5d4678b4\
        500a944657430c841d9eb31da13296c83167303021becac8e5dd5b80df5e119e77e041b44adeae8e9619f14755d36163\
        02b6039ac1c8cf6aba752cb9b37866612a81dfe6fb52194a429c098bf8f2e7aa4ed13649c6191c8836b8722b75318ff7\
        ebff4ca43354d696533b46fd4963464269af627b7aff2ab06f1dc210493b1b61bcbe54f8a6a7d6e6df1f3eeb46e78338\
        64f77cb10caa5941eb2b0437ac362d7891af53393ed20e68134ff3bff818bc1b78d8080667ffb0a6bccc21d6c4a831e2\
        2028e2b3f6996d5d55c438b53966c2112e6e1652b0144c448906e8fc7f776c281102b356df04b92997c196974c790450\
        9a7711bbfb74e808100a6083575013a25dc97fc907113000726c2af33f25bae9f16731247502a117389df5b4fd248c2a\
        ea005dcb80fb0a0d8300009d22f107eaa0bc907d41619ed031f3e1518c02b9418db243f86a45236a9d943579aa4508eb\
        e12e3d51e940b7fac2ee7327f176ba44218ad81c0c126d319e59520c414f638bb28c894ae4324e196a77e5653f057602\
        e60911097c5c092c4c32affed6a9d8d9b1dcd4a0ac4a1634e997c6a5434c0c08d9059665dc6108a0a0786a05a4dd623f\
        2a7ee4423677211d085e762d2efea91d6d8e08d4526114fb5f1324ed2fdd1436cd66d07e1bd682922ba4d59f2157c0d6\
        71996f220cbd2c8e5b77df48eebd3fe15d1496fb01e4461da289b42ae1a33a394ad9214167217ac8fe959fa1c97985e1\
        a5db7263d92ad9d458f58beb9264faea1989a8a8d14e4598be7eaddcb226506f7ff5e6153539471f145b87274ab6fe5e\
        6c5e2b54664807550043cd83a59c2f42bb41b60455a8f0de228d4c44ddb5021109be8221126a12574fd8a6952ab43ade\
        ee1f105d262faf19f49c502e168f198a2ab61e8daebcce6799780d2ed5ed3066fa6bde64a89a8afab44eb937f4fa94a6\
        644daf6b445591c1b42d58f454525e14f3ec4d5e926ae6b89fcde2b17a4d24a8dd680cd31d871b17b2e8754d4a8a69cc\
        ca407776b0db835838386ef70b9ce18b3d10101f6a00e6a93986476ac71eee84b3a63a7c8a3b57904b84086c2dda6335\
        aa9432b0079a1f836450aad93b99e5465dc2de3476687274ce2f615fab9c61aa01229f39c4542f01a84197505b061531\
        0fe1682e2c3fc48616ee671751d5113e38adb15ed42b21ffebc2dd57d34a3a2ad0586056f82fc91f2dbce02d8c265924\
        dc8f82a73c836e307f67fa767856c60fc1a77a99cebd2be06790039af22edcd556c950840f103935d3c2597a4dddc34d\
        934b4167a6e0be8dbd6c6f7634eef4d42f0b6bffe9432fd23097e11ce76cab37f7bbd68f94a4e8d6aeb7f0497f93ede3\
        72233c86abc4a8791f4fc4aa8ec48f2d59c9e4ff5a350ddf11266ffda4990a6798aa4388f22287275fb798e41bd53f2a\
        dab73175969fbb0c6821d663ffaa12c1b48ed5336d6b7d0e26443c9b4015617c947d00a4ad6a92bb44128dadfaa10ec7\
        31a24bf478f3029b23bba508d82325e69638aeacd2ee682ec0c6ed01a785413d32d27ca583bb072a970f4b00e031f36e\
        95e85a961acb3c22c20361b719bfce6b5df8438a9a7d67cd68eba214cf92796b95acae91f62144c03a9a5ea43e2383f9\
        764af8af5ef2fff4fb22f4de7c609d665271d6b644c35c4203c652a16a237f3e242a8d4eeedce4e28d6554924d6b2c41\
        2dd4ff9838b51030b0977b36142fb302d61712694e5d4d3dd39d04961e636489c4f516e52f319d3f32e2a6dfc34c8e1c\
        9415da639df028671b3992cdcc19d2447e7ab3b3a43e9e77efaed6972b441c0bbd74490b6685fd357c76ff46c7397045\
        c477774df06bfecc51f93e1e455115595d59bf6d1f63126756ca43e15e0fa02de197676e10b904b214fbb2f5b81b9307\
        38fa07c592d48b9a4b2930e71f4c4754be12ac4ffa4efa40cc23eff7d6c48d5fb913e265009511c061da1876f6c816f4\
        8d2c1714466ee8b0d849014713b8e5094d3b7c3ba5c3f453222f3093a936877df4b59ba35fb1632125302d7a69dab8e8\
        8a4b0e2b808a4d1bef8e1493cf52651cbe139c991ff7ed24d282e5960ae52e24e5cc28221e66eb46153050afb2e40738\
        4461f350e231bae21a33a0755f20ff06bc7e0a6a7a1bd1e19b9609ebc60a1df59b561d642104b8042af0706959424854\
        a2f06e5b4b011571249b3991caf250dfdea907de5efd9777cb7dfdfcfc8f5ef0c4d9c084e7193c02c50bdc3c88171ed8\
        e5dd99356e83acfa55650ff0cca62b852152e0ccc2d6f318f7502b8549f2e56a02538a00f5aeaf42549307824d7cadd2\
        d566503cdff73bd37de79f566bbc1e63c94d918a8b360977ce7b0bf6e458148ef9f885ba6b5df2513c9baa8fcc8541ee\
        3b6e51fd4cfc823450ca41038a6169834d0154e4bf9c20cd0397ff516e0fe946753818bec9f780ba6e90e908762c74c9\
        3b92ed28b679ef418ffb38d48387c185a9de96c068b15ba12f52f7a84e05db449132a365b76326fc762131d77f8421c1\
        665d145e7174443e204e93be2e2740328e3f49b3e2facf19ad1e299b49210b384d1095271fefc58771601d8c074d2ef4\
        9f39d2d0f73a563dae795b097de156494ac837c71286a8f3682e423267e74ad6190e14111cc3972f16bd1304e0bdec9d\
        750600c9cf606a30a55c4f88d657e2d20d594400940651b6d97292d60ab03802ba9fdb8b1a3478b4202d9cd621dea980\
        37dd36640b2d8efa1526ab2702ef2fbb3883268b6afb231855e9a006a16c718931b134ddb1190c64b1b7aa2fefea2737\
        348ff680f15dff6c7378fe448e75ac4239d0e150f371ea8d4929d57dd2afe0c456ca09610c827a4cf37e9f38c866fbb5\
        74f7b4ec55435a392f65e62ef4cc1198d74eb7e29f720063489f43cd20e3051d3429a38b0e8a0dd7679889b6ca92e98c\
        ceb23070c165ff4a3a9207042910a71690999ba988771d8bc809fbcb68fad71ecc2f8b626c7c489b024884d476be329d\
        98f342a39d604b00e8ecb704f5a27923c4be795515f5294930ac53cf3f93bfffb98717bc8b2268c65de43f548d104b9e\
        000d20cda2c237891f3b21dfc42aea3010c095bd81796b4efbb2104f65195e3b405c677e83fc127332ccde3d608f9c22\
        08054536717f97b3fb989442b59bef0cbb20311e5206d02cb85702536c0144b3e961ca176e820a003f46f75978055c19\
        9d1fcbcb1bcbf18b5362e2769f56f7fad1db9956e033c8a3c8686e03d5662184333b6dbcb80d0102704fc4478c377ea6\
        13b2b3b2c1d51cee086435051917a9b86afeca8ccde5c922e524d36bd46d8bb3d19cac4ff286d0fcd11002a055bbabf2\
        86af64448d3d8aa757e0bb3708fe3a0d3ace190f68bd36634c9eacd5b878b38b84ad57fcfc15e27e6c2c0bf5512f7e1d\
        d1d08a14b51b578df9540ea9085f1d41769a92d0246c58925958f6711f44d3c06c774ccfb13afd4c978f8cfe27b0b4b5\
        9d498bd2186a16e534ef58ae0c02ea4abe711ffa15b2da1cba70f1a738f7aa237650497a54aca151003eddcee0b6a0c0\
        4598cf48c7df1a45d69f1e2b87a85389c09408990189859c3197866abc444a9f5bdb93400aa14c67e412d6e0eb100499\
        cd7975a01e06a05d745436359e9d1d7d5f71da1b6b3314157e99cfcbeafcd0266a3bf7c428a67dcef324314b56ec57e5\
        a1e042224392da6e5ad5c762d288d2a5032f4c387394fd3f293749b563dec8d5946431aaab0c59ba83c0bae997319cca\
        fdae924db8654bda1bcda18dabe0bd8795a4abfb4b4374c94bc9be40c722970533c9ce2957941dac0fa51720a4a0f153\
        9edfc65980fb251af3212bac0ebd9bb88ca97af63d234dc0805c0d29da532e8f5d0610e1ec2198df9df7bb4b21988ada\
        e653161bbff88f2c212db50cdb8355c8d53b9e3f9f476c4b260080fed323f5c9d0dcb45f63cecc0969bdc7ea0840eccd\
        d8a06c5d9b5b450ebbf8ce990c42cba1966462d426f78fdc8e43a845c23519f3f039c4cc05d1da747f25b0fea364508d\
        a206b6c86bef3c57a7e2e99817527ce18472324b851329baa5bd135b032bc21369a392103d6785455218d65208000206\
        f6c30576046d4a2df7d95f38c2550f3e85a34ad10ab6c7c978d8eaf1ef51fc85ce9f90bae91c6c96804e480575ec3f24\
        2c37c0440d6e48926abfb1cc8e567aff54c5d5502b109b3aa7d6b4a71f457325b8bc47aa4c02a3768d7955ca4f5e78b2\
        ec76716d59ffbf0776cb77c7d84763a47704125cd247ef9210651808d88abdf1194ea74728b8941ed216623a43516d12\
        f0fbd33e9c8805f61429ea5adf12e70fa18bdc23e4563054aef8b65559d399b6e82903b62cb19152617647ba7f2a5941\
        eb8089de10e93f98871ae64dbdc755f05b00d42fbbf32647407a4eb2743b1f3333f089a3ed24eefb19e4d67cb8d58041\
        6562e214501fdece4aeeb755cefd9630514613bfed53441b7c7e8dd07139e10df25332bdea3978c6a13a3a4624d5e007\
        44d11409245e2fe96bf3d80fc4cd5a2f62b297f72d3ec897930e3f0a07153f6d5d1542f2045c31ebfb0ee0b215ed8e21\
        3eb87a46a4ce1960b813f21fc9796a4cfffdd8e30cd63c391c53d9c373a6ba0c98a1a00151162a193ef9cecb8732de00\
        562d287473bb75c63b66d229b87c0610722b3579341daca4b37cf097494f9d3a0e3141791fb11e3c4db7c539ed9c4b28\
        48036a1cf9789a3ffe792eaedf7e6ff15bbc10aeec3b137ec62600bd44e6a9d686be074ced610a325ba20ed3972576ed\
        e20b93c364c52b489c55040b2e957966b8478bc21b0c181a932ce87e3abcf2b6eabc74a699d1f0d537c3ab0645154e8d\
        213463ee762079ebb6aa219f26e0b114819d4ddce63537c41e10ad492015089db696b8d249b7e246ab9ecd957ab42b5f\
        6a8680ef13d7fa8fb0b11f18f8ad558ee11e598bea48163e7187fafc5a4dfb39cfdd35b36c8cee336701782247b8a743\
        bc5dcd678067ba401928512da17316af50f1eb8d9fed89bd031e54ea4a3ecdc3476d6a5e32067535294b78e3398de0f7\
        e35432a97adac3f95e23963a628d80805872aa4f9240a1c60fb0ed7e2153c41e0b3f2a42d6e5d91f307939b7f7014ebc\
        5b6db5408f1f0df81dc81979987c8a6a3f2d2d95f42f8151f14e710b5389ee90c5760e45c0cd3dd803e4d19864b42b2d\
        bac1c6f34a490bc0255a1c1a751ed3a99f676364e13a8f9f21e95ba41504dd4337c04ccedce958b327c31dfc27aca194\
        393b0baf0b64b504fffe24caa17610bd2b0a9a89bfaed6f35e6257248e61b7a24bead3f464416cb8450c34f56e5709a5\
        41c47c7e01b68cf47d9d60807513cfded6d16e176d590290dc7c4d5233543215ce4d718f08e45ed28107f84a10e50a92\
        45f9d2bea387e7331b01a51adc1e0541a5b31b93281c6a74b1da14cfa5eb7e4a59c3aaf73b06a09cde395fc711b00969\
        d50d6987c9dec61517df215d07c20bcc2a33c458db0d3b57db465176a4f981485bab4c7d81bea5a7c3789591689d8268\
        c4729a460b22dd2e0a65cb09e645b305e771a0de5450de87f4e76a885dfe28d8c5b3e76d8c1764b487ffc8a578fa35ed\
        4a406daf4830cba611632f15371b938ae65fc8b7b5850ee0f5e49835a9792727921a1cab40a0aec622d51a2e10b07044\
        8acd9f0cd61c1836263c29ba43d114b81b39e791e965842706dd7b41d1fb5f5124ce64de6ff5dc1980517594f6b95e67\
        cd139527eac3c846115940f9b9357872ecb65694004ba228fd3197efd8d9418d492d5f3821590a11e5a6813a3e678a22\
        3929cac7236b200881b8ebf74768ff8d867f4863c72a4cfc755dffe93c2477922377237cf112c6f1e7dd5fcf1f95a445\
        15ccd74bd9bfa19d18b78270071c40b568ca491b47aee63ea3a7f2f708be1e9ba70173189ab1e6ce54ae1a6553d28789\
        0a65729d440cc22dbbd2fbf1ae02256bec1516a4cbecf12b6a672392a448ad90971021901eb6501c2a14cadaa98cb159\
        cc85a27f9a3d13a0d372b3e0240ac1a7d09566da9514a8966ea78d4f3840a9af37f8fe2048053353d3dcddaa0c5c2150\
        0a1b7b31b02a2b6e92272518931c3cad9005ad3b630a6f5d0f2535808d5469fd049059f92a5df463c1fd692be86d0622\
        6aaa26e5a34cc77c2a79812fb5b36c4d9ac45507a1932e568b13ce134672cb023477f4a8311dd5b4981e29a6662e0167\
        f36a32d1b416cdc52d723e8568d494822100352be323ae84ba4b69663c354dbdc78c88157bb4ab16da9a6a4431fbaaa8\
        5cc62d53265c59f3932b77696ad33bfa020a7b72942a936cc9415cba6155d8c09716f6a1ebc430232f9d6c45aac450b6\
        6f137a4115bf51cb3892c480dca9eb70d76f14b78eb7c62a8c0b4a9673aa01ec59cba851c497452697811fe976211def\
        9588172f7d136cd6822b50f9b1825f72b2e6aa61aeee25672e0f2314de8874ccfb6e2f116dbe1ce9d5f8bef6c588c7ed\
        f105ed770d71e8d9819251bce5840eed74c55daab24cd4976f49afe6c1cf4518370c187d786cbf4ea28ed2ae2f108ca8\
        e4debbeb1beb87223ef0b968b62c1586907505ebae785afa71c944ec3ca1080ac34679024576240c58c90d0934fb82fd\
        33586973ee4229de4357ff8535f56243b1b3ce367ae39e79e17e36117ed7ae5cd2059b58534aa2a4b8b3977e8d12af3a\
        0ebcfbe7c059b97abfbe2b642a1bc9f0018ac97b055a7c4fac2e7895840629e813adc8ef333c030ad6bbbe3bf66e0c86\
        59c2b26551ee0b0de75c99a6bd60dc6cdaca0d28cc820cb3fd3854af29e11b20873ca1e924759f308021a43defbfbe7a\
        649b6cac46e91005d93dcc9f53cd494192396fbc01817d90f3b59c3d8ce601fd25ff9ed07451f4f75f1f34697c98ea04\
        8a16a60e8a02f3b3b73f4c673225875312625662e400c6aec542e9c8a26b0623c1e4b48273165f2670b3b92d33ac13d1\
        f4016c70578788d3be878fce2931dd446b7e331b90e64bc564516f7a610f6147d5ddf0a2b0963023fc3f6ff7aa67aa2a\
        063dd13e822c7d990e70de98a6d8f86d4d0bdd0263f3b7a521bf8bfcf708c0ba11f385c7627824871f0649841238ab5a\
        b7c671998e786dc70d1f7774e60c8097e87ca43914c0fbf93a3ea1f9e1863ee5dab802be89c9bfd9b3c838e8c2c1e407\
        df7405b0e9b67606996aa142c6a24903090ed875995c8aaefaa944db8881409fe86fd66928c132c864c11d9c51c0ed68\
        9309e4a490bab05a3b118fb2e6908f269b2d3aee379369d4597540efa63ad9ab03cd4ff774b7108a599cd98b5f89d704\
        7912359c96c59615446a8550f3b450e84f2be0b18da1aae6ccd9aa93c603abf80f2eb647baa7019a36ae33b0a919c1f6\
        d48ddb437bd142122092abec64060e63001ae457074c3c47edcc377cfab09a7f5cc71dfbaa4eb16b29b542e2645cfb69\
        d2897b237619e1e56a6de86d524f57ea6f22bcd3f536d44242211af01162b1d0cd1ba979d189fc05388bfea68357840d\
        21a3c3c272acc7b548d0e6d5434a5247c82c35b656863900711d732cfb3ef4e8a1f7115e6f94ffdd0a99df196dfca3d9\
        908300c24882ae02ccf32c49c66fbbe5bc38f26cb90cf5d1220a08b61f992081351a0f04b3a0a7abe04039321ad8635c\
        8154d30b98a40abbdf36ae4794105f9c72722cdce584c59a1d1ccfc4f868268469d9dc82643d23a998837ff18c94fca2\
        a7514ab6a2f2d9fc2cae9a0e85ae632bb116718be514f708ea7c3ac334900ee38c6b34cf79d7459539c39067f4eeb765\
        defd00ca14e06e01092427333c49914eb60d84c48d72cb89357a8de4f47c3037a40272e72aaddb7ca17cab0fd2a965c4\
        c5bcc55689639a7f8131f3b5e8dcbbaf4fde07c02d5fd84ca1bf2c17e60dba29a35a9af1bbe6892d28693374e42e8db0\
        62147deae13c50cfc2812de56477127804e5014721d14e9c04f01e4702ded4b66bb3de16db66c8e363cb0363aab9d125\
        b7a9bbf094070b45ea7129dd435f88274a513cb64d74bca55b9910f82129214ccf1df15f46da1eb939c35fa2eda1d7d2\
        eed339a436b42a006aacf437aede88d705b93c2789a144fbd863a4bb3924553a63078973a4d3818a9cb66d39beddc9dc\
        b508284dc988f4854263e06a23ee0f9f23ffc69d1c6fe7c1332d5becc1644204c79b271ee05497ffcb276cc92ec60730\
        08adc90074d9cc06d2e07d896b4ae5ef1d7a8ef26071539968ccbd56f66ca201cf7a74dab7bfad1d749b887698258d1b\
        dcff45dbe74d07d0f03069cd63e3eb91c42eb7c4d6d58b03177fcc48b81431f8e3ac835b232c962570d069cae8c490b9\
        f2a28907f0cd7f6404795dcf8d7e7d3e6fe4f843f870b22ba07818772689c813bdf696117c8a440836ce797fe3346392\
        04436a648399c9d740a066cde016a68a7386e534a60804a73ad457ae2be16df6a9c83b5ca26ab6ad32704ddab1499cfd\
        5b8d003e2f0372226d32bf63962e1d4136235df5cb388b29fa86176e83db0e602a3af83d027351df51847d1be546a790\
        83a75ae7b643e1c6e99cfb3bd158c89163b4b59e9ce635010abdba24ff702a37cee6a4f65fa5295c23225b2614c7d2c2\
        712b8f3256657949a201bad258b758431093777a4d9d9f7fb8036053d19b1f0d87f659543230236d7680c1d3e84ca3b5\
        95779891bae4d9a352d601e6a50f03bd38f29b61e788b20556451b58b891d80ad297d3dc5b5ccbaa05b9728962242234\
        82e03f8ef95aadcfae7bc6280cb2121243da82060937fb422f99a7af46cb64f6";


    #[test]
    fn acvp_keygen_sha2_128s() {
        // ACVP SLH-DSA-keyGen-FIPS205 tgId 1 (SLH-DSA-SHA2-128s), tcId 1-2.
        for (sk_seed, sk_prf, pk_seed, pk, sk) in [
            (KG0_SKSEED, KG0_SKPRF, KG0_PKSEED, KG0_PK, KG0_SK),
            (KG1_SKSEED, KG1_SKPRF, KG1_PKSEED, KG1_PK, KG1_SK),
        ] {
            let (got_sk, got_pk) =
                slh_keygen_internal(&arr16(sk_seed), &arr16(sk_prf), &arr16(pk_seed));
            assert_eq!(got_pk.as_slice(), hx(pk).as_slice(), "ACVP keyGen pk");
            assert_eq!(got_sk.as_slice(), hx(sk).as_slice(), "ACVP keyGen sk");
        }
    }

    #[test]
    fn acvp_siggen_internal_deterministic_sha2_128s() {
        // ACVP SLH-DSA-sigGen-FIPS205 tgId 31 (internal, deterministic),
        // tcId 271 and 275: opt_rand = PK.seed = SK[32..48].
        for (sk_h, msg_h, sig_h) in [(SD0_SK, SD0_MSG, SD0_SIG), (SD1_SK, SD1_MSG, SD1_SIG)] {
            let sk: [u8; SLH_SK_BYTES] = hx(sk_h).try_into().expect("sk");
            let pk_seed: [u8; SLH_N] = sk[2 * SLH_N..3 * SLH_N].try_into().unwrap();
            let msg = hx(msg_h);
            let sig = slh_sign_internal(&msg, &sk, &pk_seed);
            assert_eq!(sig, hx(sig_h), "ACVP sigGen internal deterministic");
            let pk: [u8; SLH_PK_BYTES] = sk[2 * SLH_N..].try_into().unwrap();
            assert!(slh_verify_internal(&msg, &sig, &pk));
        }
    }

    #[test]
    fn acvp_siggen_internal_hedged_sha2_128s() {
        // ACVP SLH-DSA-sigGen-FIPS205 tgId 67 (internal, hedged), tcId 583:
        // opt_rand = additionalRandomness.
        let sk: [u8; SLH_SK_BYTES] = hx(SH0_SK).try_into().expect("sk");
        let msg = hx(SH0_MSG);
        let sig = slh_sign_internal(&msg, &sk, &hx(SH0_RND));
        assert_eq!(sig, hx(SH0_SIG), "ACVP sigGen internal hedged");
    }

    #[test]
    fn acvp_siggen_external_pure_deterministic_sha2_128s() {
        // ACVP SLH-DSA-sigGen-FIPS205 tgId 19 (external, pure,
        // deterministic), tcId 160. The external pure interface signs
        // M' = 0x00 || len(ctx) || ctx || M (FIPS 205 section 9.2);
        // slh_sign_internal takes M' as its message input.
        let sk: [u8; SLH_SK_BYTES] = hx(SE0_SK).try_into().expect("sk");
        let pk_seed: [u8; SLH_N] = sk[2 * SLH_N..3 * SLH_N].try_into().unwrap();
        let ctx = hx(SE0_CTX);
        assert!(ctx.len() <= 255);
        let mut mprime = vec![0u8, ctx.len() as u8];
        mprime.extend_from_slice(&ctx);
        mprime.extend_from_slice(&hx(SE0_MSG));
        let sig = slh_sign_internal(&mprime, &sk, &pk_seed);
        assert_eq!(sig, hx(SE0_SIG), "ACVP sigGen external pure deterministic");
    }

    #[test]
    fn acvp_sigver_internal_sha2_128s() {
        // ACVP SLH-DSA-sigVer-FIPS205 tgId 31 (internal): tcId 427 passes,
        // tcId 421 fails.
        let pk: [u8; SLH_PK_BYTES] = hx(SVP_PK).try_into().expect("pk");
        assert!(slh_verify_internal(&hx(SVP_MSG), &hx(SVP_SIG), &pk), "ACVP sigVer pass case");
        let pk: [u8; SLH_PK_BYTES] = hx(SVF_PK).try_into().expect("pk");
        assert!(!slh_verify_internal(&hx(SVF_MSG), &hx(SVF_SIG), &pk), "ACVP sigVer fail case");
    }
}
