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
//! NOT yet implemented (next slice, gated on embedding the official
//! FIPS 205 / ACVP KAT vectors first): ADRS, the SHA2 hash functions
//! F/H/T_l/T_k/PRF/PRF_msg/H_msg, WOTS+, FORS, XMSS, the hypertree, and
//! keygen/sign/verify. McqrScheme::SlhDsaSha2_128s (0x02) must NOT be
//! made the default scheme until sign/verify passes those KATs.

use crate::hash::sha256;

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
}
