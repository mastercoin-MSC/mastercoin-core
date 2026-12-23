//! Frozen protocol and security parameters
//! (STARK-PRIVATE-TRANSFER-SPEC §1.2, §2.3). Changing any value here
//! is a spec amendment.

use crate::sha256::sha256;

/// Domain-separation string for every SAFE sponge header (§1.2).
pub const PROTOCOL_DOMAIN: &[u8] = b"MCL1-STARK-v1";

/// `u32_be(SHA256("MCL1-STARK-v1")[0..4]) & 0x3fff_ffff`, recomputed and
/// pinned by the vector test below. (The source memo's draft values
/// did not survive recomputation; these are the recomputed ones.)
pub const PROTO_0: u32 = 0x383c_3c16;
/// `u32_be(SHA256("MCL1-STARK-v1")[4..8]) & 0x3fff_ffff`.
pub const PROTO_1: u32 = 0x1b84_bae6;

/// Recompute `(PROTO_0, PROTO_1)` from the domain string (§1.2).
pub fn proto_constants() -> (u32, u32) {
    let h = sha256(PROTOCOL_DOMAIN);
    let w0 = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x3fff_ffff;
    let w1 = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) & 0x3fff_ffff;
    (w0, w1)
}

/// SAFE sponge operation tags, capacity lane `state[18]` (§1.2).
pub const OP_TAG_PK: u32 = 0x01;
pub const OP_TAG_NOTE: u32 = 0x02;
pub const OP_TAG_NULLIFIER: u32 = 0x03;
pub const OP_TAG_MERKLE_NODE: u32 = 0x04;

/// `Poseidon2BabyBear<24>` geometry (§1.2): width 24, rate 16,
/// capacity 8, S-box `x^7`, 8 external + 21 internal rounds.
pub const POSEIDON2_WIDTH: usize = 24;
pub const POSEIDON2_RATE: usize = 16;
pub const POSEIDON2_CAPACITY: usize = 8;
pub const POSEIDON2_SBOX_DEGREE: usize = 7;
pub const POSEIDON2_EXTERNAL_ROUNDS: usize = 8;
pub const POSEIDON2_INTERNAL_ROUNDS: usize = 21;

/// FRI parameters (§2.3): blowup `2^4 = 16`, 34 queries
/// (136 bits of query soundness), 16 bits of grinding, max arity 8.
pub const FRI_LOG_BLOWUP: usize = 4;
pub const FRI_NUM_QUERIES: usize = 34;
pub const FRI_QUERY_POW_BITS: usize = 16;
pub const FRI_MAX_LOG_ARITY: usize = 3;

/// Challenge extension field degree: `BinomialExtensionField<BabyBear, 5>`
/// (§2.3, ~154.5-bit field, ~140.5-bit algebraic soundness).
pub const EXTENSION_DEGREE: usize = 5;

/// True zero-knowledge is mandatory (§2.2): the verifier must
/// use `HidingFriPcs` with dual `MerkleTreeHidingMmcs`; the plain
/// `TwoAdicFriPcs` leaks trace evaluations and must never be wired.
pub const HIDING_REQUIRED: bool = true;

/// Exact Plonky3 pin (§2.3). `0.9.0-rc` deprecates
/// `p3-poseidon2-air`, so the minor series is locked to `0.8.0`.
pub const PINNED_PLONKY3_VERSION: &str = "=0.8.0";

/// Slice P1 chosen parameters (issue #751, maintainer ruling
/// 21 Dec 2026): BabyBear base field, `BinomialExtensionField<_, 5>`
/// challenges, SHA-256 outer FRI (`MerkleTreeHidingMmcs` +
/// `SerializingChallenger32`), `log_blowup = 4`, 34 queries,
/// 16 query-PoW bits. Conjectured soundness per §2.3: 136 bits of
/// query soundness + grinding, ~140.5-bit extension-field
/// algebraic soundness — above the 100-bit floor of the ruling.
/// Trace geometry: one Poseidon2 permutation per row over
/// `TRACE_HEIGHT` rows (52 scheduled permutations + 16 limb
/// range-check rows, padded). Proof size is measured by the
/// `valid_proof_verifies_and_fits_cap` test and must stay under
/// `MAX_STARK_PROOF_BYTES` (262144 = 256 KiB; raised from 131072 per
/// Antony approval t794s2755, 9:15 AM ET 22 Dec 2026).
pub const TRACE_HEIGHT: usize = 128;
pub const LOG_TRACE_HEIGHT: usize = 7;

/// Zero-knowledge offset in Plonky3 v0.8.0 `Proof.degree_bits`.
/// The uni-stark prover sets `log_ext_degree = log_degree +
/// config.is_zk()` and stores it as `degree_bits`
/// (p3-uni-stark 0.8.0 `src/prover.rs`), where `is_zk()` is
/// `Self::Pcs::ZK as usize` (p3-uni-stark 0.8.0 `src/config.rs`)
/// and `HidingFriPcs` declares `const ZK: bool = true`
/// (p3-fri 0.8.0 `src/hiding_pcs.rs`). The verifier mirrors
/// this: `validate_degree_bits` treats `degree_bits` as the
/// extended (ZK) domain and `degree_bits - is_zk` as the base
/// trace domain (p3-uni-stark 0.8.0 `src/verifier.rs`). Because
/// hiding is mandatory here (`HIDING_REQUIRED`, `HidingFriPcs`
/// in `config.rs`), the offset is exactly 1, not 0. Round 9
/// pinned 0 and CI measured an honest 128-row proof carrying
/// `degree_bits == 8`, confirming this offset (PR #757 Round 10).
pub const ZK_DEGREE_BITS_OFFSET: usize = 1;

/// The only `degree_bits` a valid proof may carry: the extended
/// degree `log2(TRACE_HEIGHT) + is_zk` = 7 + 1 = 8 for the
/// 128-row trace under the hiding PCS (see
/// `ZK_DEGREE_BITS_OFFSET`). A 64-row trace under the same PCS
/// would carry 6 + 1 = 7, so pinning 8 still refuses every
/// shorter trace. `verify_stark_proof` rejects any other value
/// before calling Plonky3, and the
/// `attack_trace_height_pin_refuses_short_trace` regression
/// asserts an honest proof carries exactly this value.
/// (Gemini red-team B-2, PR #757 Round 9; value corrected in
/// Round 10.)
pub const EXPECTED_PROOF_DEGREE_BITS: usize = LOG_TRACE_HEIGHT + ZK_DEGREE_BITS_OFFSET;

const _: () = assert!(TRACE_HEIGHT == 1 << LOG_TRACE_HEIGHT);
const _: () = assert!(EXPECTED_PROOF_DEGREE_BITS == 8);
const _: () = assert!(TRACE_HEIGHT == 1 << (EXPECTED_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET));
pub const FRI_LOG_FINAL_POLY_LEN: usize = 0;
/// HidingFriPcs requires at least `Challenge::DIMENSION` (5)
/// random codewords to mask extension-field batching.
pub const NUM_RANDOM_CODEWORDS: usize = 5;

/// Number of BabyBear public inputs in the unified AIR (§2.1).
pub const PUBLIC_INPUTS_LEN: usize = 69;

/// Slice B activation gate (#751): private transfers are enabled for
/// signet/testnet/regtest rehearsal only. Mainnet stays disabled
/// behind issue #306 and the Slice C audit; the prover and the
/// verifier both refuse `Mainnet` before doing any work, and L1
/// activation remains parked at `NEVER_ACTIVATED_BLOCK`.
pub fn private_transfers_activated(network: mastercoin_ledger_core::LedgerNetwork) -> bool {
    !matches!(network, mastercoin_ledger_core::LedgerNetwork::Mainnet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_constants_pinned_by_recomputation() {
        let (w0, w1) = proto_constants();
        assert_eq!(w0, PROTO_0, "PROTO_0 must equal SHA256-derived word 0");
        assert_eq!(w1, PROTO_1, "PROTO_1 must equal SHA256-derived word 1");
        // Both words are masked below 2^30, hence canonical BabyBear.
        assert!(PROTO_0 < mastercoin_ledger_core::BABY_BEAR_P);
        assert!(PROTO_1 < mastercoin_ledger_core::BABY_BEAR_P);
    }

    #[test]
    fn fri_parameters_meet_128_bit_floor() {
        // Query soundness alone (34 * 4 = 136) clears the 128-bit
        // floor before proof-of-work grinding (§2.3).
        assert!(FRI_NUM_QUERIES * FRI_LOG_BLOWUP >= 128);
        assert_eq!(POSEIDON2_RATE + POSEIDON2_CAPACITY, POSEIDON2_WIDTH);
    }
}
