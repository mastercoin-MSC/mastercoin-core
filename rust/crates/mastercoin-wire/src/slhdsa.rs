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
//! McqrScheme::SlhDsaSha2_128s (0x02) must NOT be
//! made the default scheme until sign/verify passes the official
//! FIPS 205 / ACVP known-answer vectors (still not in hand).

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

/// slh_keygen_internal (FIPS 205 Algorithm 21) with the three secret
/// seeds supplied explicitly: SK = SK.seed || SK.prf || PK.seed ||
/// PK.root (4n bytes), PK = PK.seed || PK.root (2n bytes), where
/// PK.root = ht_PKgen(PK.seed, SK.seed).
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
