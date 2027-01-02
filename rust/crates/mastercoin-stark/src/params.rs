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

// --- STARK self-batching v2 (STARK-BATCHING-DESIGN §1.1, §3.1, slice 2A-2) ---

/// Domain-separation string for the v2 batch proof system. The
/// `Poseidon2BabyBear<24>` note/nullifier/Merkle hashes keep the v1
/// SAFE headers (`PROTO_0/1`) so v2 proofs spend the exact same
/// notes as v1; `PROTO_V2_0/1` separate the v2 AIR's public-input
/// transcript so a v1 proof can never verify as a batch proof (or
/// the reverse), per the version domain separation of spec §3.1.
pub const PROTOCOL_DOMAIN_V2: &[u8] = b"MCL1-STARK-v2";

/// `u32_be(SHA256("MCL1-STARK-v2")[0..4]) & 0x3fff_ffff`, recomputed
/// and pinned by frozen vector V1 (spec §4) in the test below.
pub const PROTO_V2_0: u32 = 0x0d4d_fed3;
/// `u32_be(SHA256("MCL1-STARK-v2")[4..8]) & 0x3fff_ffff`.
pub const PROTO_V2_1: u32 = 0x1bd5_bec4;

/// Recompute `(PROTO_V2_0, PROTO_V2_1)` from the v2 domain string.
pub fn proto_v2_constants() -> (u32, u32) {
    let h = sha256(PROTOCOL_DOMAIN_V2);
    let w0 = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x3fff_ffff;
    let w1 = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) & 0x3fff_ffff;
    (w0, w1)
}

// --- Phase 2B-1: Poseidon2-FRI zero-trust multi-user inner STARK (MCPT v3) ---

/// Domain-separation string for the v3 Poseidon2-FRI inner STARK
/// (`STARK-BATCHING-DESIGN` §0 & §3.1). Users prove locally on their
/// own device with this inner proof system so spending keys never
/// leave the device; untrusted L2 batchers verify and aggregate the
/// inner proofs in Phase 2B.
pub const PROTOCOL_DOMAIN_V3_INNER: &[u8] = b"MCL1-STARK-v3-INNER";

/// `u32_be(SHA256("MCL1-STARK-v3-INNER")[0..4]) & 0x3fff_ffff`.
pub const PROTO_V3_INNER_0: u32 = 0x23b0_4b7f;
/// `u32_be(SHA256("MCL1-STARK-v3-INNER")[4..8]) & 0x3fff_ffff`.
pub const PROTO_V3_INNER_1: u32 = 0x3a5e_6835;

/// Recompute `(PROTO_V3_INNER_0, PROTO_V3_INNER_1)` from the v3 inner domain string.
pub fn proto_v3_inner_constants() -> (u32, u32) {
    let h = sha256(PROTOCOL_DOMAIN_V3_INNER);
    let w0 = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x3fff_ffff;
    let w1 = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) & 0x3fff_ffff;
    (w0, w1)
}

/// Domain-separation string for the v3 outer recursive aggregation STARK
/// (`STARK-BATCHING-DESIGN` §3.1).
pub const PROTOCOL_DOMAIN_V3_AGG: &[u8] = b"MCL1-STARK-v3-AGG";

/// `u32_be(SHA256("MCL1-STARK-v3-AGG")[0..4]) & 0x3fff_ffff`.
pub const PROTO_V3_AGG_0: u32 = 0x232d_d049;
/// `u32_be(SHA256("MCL1-STARK-v3-AGG")[4..8]) & 0x3fff_ffff`.
pub const PROTO_V3_AGG_1: u32 = 0x34bf_a8d6;

/// Recompute `(PROTO_V3_AGG_0, PROTO_V3_AGG_1)` from the v3 outer aggregate domain string.
pub fn proto_v3_agg_constants() -> (u32, u32) {
    let h = sha256(PROTOCOL_DOMAIN_V3_AGG);
    let w0 = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x3fff_ffff;
    let w1 = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) & 0x3fff_ffff;
    (w0, w1)
}

// --- Phase P3A4: Unified InnerVerifierAir / Recursive Fold (`MCL1-STARK-v4-FOLD`) ---

/// Domain-separation string for the v4 constant-size recursive fold (`P3A4`).
pub const PROTOCOL_DOMAIN_V4_FOLD: &[u8] = b"MCL1-STARK-v4-FOLD";

/// `u32_be(SHA256("MCL1-STARK-v4-FOLD")[0..4]) & 0x3fff_ffff`.
pub const PROTO_V4_0: u32 = 0x0f57_6ebb;
/// `u32_be(SHA256("MCL1-STARK-v4-FOLD")[4..8]) & 0x3fff_ffff`.
pub const PROTO_V4_1: u32 = 0x05c3_25a5;

/// Recompute `(PROTO_V4_0, PROTO_V4_1)` from the v4 fold domain string.
pub fn proto_v4_constants() -> (u32, u32) {
    let h = sha256(PROTOCOL_DOMAIN_V4_FOLD);
    let w0 = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x3fff_ffff;
    let w1 = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) & 0x3fff_ffff;
    (w0, w1)
}

/// Exact `degree_bits` for every v3 inner single-transfer proof (`N = 1`,
/// base trace height 512 + `ZK_DEGREE_BITS_OFFSET = 1` = `10`).
pub const EXPECTED_INNER_PROOF_DEGREE_BITS: usize = 10;

/// Maximum serialized byte length for a compact `P3I3` inner proof.
pub const MAX_INNER_STARK_PROOF_BYTES: usize = 262_144;

/// Maximum independent user inner proofs verified/folded in one Phase 2B
/// recursive batch (`STARK-BATCHING-DESIGN` §2 & §3.1).
pub const MAX_RECURSIVE_BATCH_TRANSFERS: usize = 256;

/// Batch FRI parameters (spec §1.1 `phase2a_compact`): blowup
/// `2^5 = 32`, 26 queries, 16 batch-PoW bits, 16 query-PoW bits.
///
/// Exact `p3-security-0.8.0` bounds:
/// - Classical conjectured query soundness: `26 * 5 + 16 = 146` bits (before
///   subtracting batch-size log terms); with `BATCH_FRI_BATCH_POW_BITS = 16`,
///   conjectured batching RLC at `N = 100` exceeds `140` bits (fixing the
///   pre-Wave-5B `124.85`-bit shortfall when `batch_proof_of_work_bits = 0`).
/// - Proven Johnson-bound (LDR) soundness: ~81–84 bits.
/// - Grover-adjusted PQ query bound: ~72–75 bits conjectured / ~40–42 bits proven
///   (inner `P3I3` 8-limb BabyBear digest collision bound is `123.63` bits).
/// - Mainnet activation remains parked (`NEVER_ACTIVATED_BLOCK`) pending final
///   parameter tuning & external audit (#299).
///
/// Batch proofs are rejected under the v1 parameters and vice
/// versa because the FRI verifier parameters differ.
pub const BATCH_FRI_LOG_BLOWUP: usize = 5;
pub const BATCH_FRI_NUM_QUERIES: usize = 26;
pub const BATCH_FRI_BATCH_POW_BITS: usize = 16;
pub const BATCH_FRI_QUERY_POW_BITS: usize = 16;
pub const BATCH_FRI_MAX_LOG_ARITY: usize = 3;
pub const BATCH_FRI_LOG_FINAL_POLY_LEN: usize = 0;

/// Narrow batch trace geometry (spec §1.1): 5 rows per Poseidon2
/// permutation (2 + 2 initial full rounds, the 21 partial rounds,
/// 2 + 2 ending full rounds), 52 permutations per 2-in/2-out
/// transfer, plus 16 limb range-check rows (one per amount limb of
/// the four notes). Transfers stack vertically in wire order.
pub const BATCH_ROWS_PER_PERMUTATION: usize = 5;
pub const BATCH_PERMUTATIONS_PER_TRANSFER: usize = 52;
pub const BATCH_RANGE_ROWS_PER_TRANSFER: usize = 16;
pub const BATCH_ROWS_PER_TRANSFER: usize =
    BATCH_ROWS_PER_PERMUTATION * BATCH_PERMUTATIONS_PER_TRANSFER
        + BATCH_RANGE_ROWS_PER_TRANSFER;
pub const BATCH_MIN_TRACE_HEIGHT: usize = 512;

const _: () = assert!(BATCH_ROWS_PER_TRANSFER == 276);

/// Trace height for a batch of `n` transfers:
/// `next_pow2(max(512, 276 * n))` (spec §1.1). `None` for an empty
/// batch (refused everywhere; `MAX_BATCH_TRANSFERS` caps the top
/// end, so `n` here is already known `1..=100` when it matters).
pub fn batch_trace_height(n: usize) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let used = BATCH_ROWS_PER_TRANSFER.checked_mul(n)?;
    let want = used.max(BATCH_MIN_TRACE_HEIGHT);
    Some(want.next_power_of_two())
}

/// `log2(batch_trace_height(n))`.
pub fn batch_log_trace_height(n: usize) -> Option<usize> {
    let h = batch_trace_height(n)?;
    Some(h.trailing_zeros() as usize)
}

/// The only `degree_bits` a valid batch proof for `n` transfers may
/// carry (same `is_zk` offset as [`EXPECTED_PROOF_DEGREE_BITS`]).
/// `verify_batch_stark_proof` rejects any other value before
/// Plonky3 sees the proof, pinning the trace height per batch size
/// (B-2 analogue).
pub fn expected_batch_proof_degree_bits(n: usize) -> Option<usize> {
    Some(batch_log_trace_height(n)? + ZK_DEGREE_BITS_OFFSET)
}

/// Number of BabyBear public inputs of the batch AIR: the two v2
/// protocol words, the network tag, the two `chain_id` limbs, the
/// batch count `N`, and the 16 `u16` limbs (big-endian byte order)
/// of `pi_batch_digest` (see `batch_air::pi_batch_digest_limbs`).
pub const BATCH_PUBLIC_INPUTS_LEN: usize = 22;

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
/// Plain v1 batch PoW is 0 (pre-#960). Batch PoW 16 is
/// [`BATCH_FRI_BATCH_POW_BITS`] only.
///
/// v1 batching-RLC bound (`p3-security` 0.8.0 `batch-combination`) at
/// [`FRI_BATCH_POW_BITS`] = 0 and the largest supported v1 trace
/// (`TRACE_HEIGHT` = 128, committed `degree_bits` = 8): conjectured
/// and proven-UDR **132.40 bits**. Inputs: BabyBear degree-5
/// challenges (`Challenge::bits()` = 155), hiding FRI with
/// `NUM_RANDOM_CODEWORDS` = 5, `log_blowup` = 4, 34 queries, 16
/// query-PoW bits, 0 commit-PoW bits, SHA-256 collision cap 128,
/// `TransferAir` (2276 constraints, max constraint degree 9, 32
/// quotient chunks, 1556 batched openings), `max_combo` = 2.
/// Conjectured composite stays 128 (SHA-256 collision cap). Proven
/// LDR batch-combination is 105.96 bits; proven composite is 47 UDR
/// / 84 LDR, limited by the FRI low-degree test.
pub const FRI_LOG_BLOWUP: usize = 4;
pub const FRI_NUM_QUERIES: usize = 34;
pub const FRI_BATCH_POW_BITS: usize = 0;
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
    fn proto_v2_constants_pinned_by_recomputation() {
        // Frozen vector V1 (STARK-BATCHING-DESIGN §4).
        let (w0, w1) = proto_v2_constants();
        assert_eq!(w0, PROTO_V2_0, "PROTO_V2_0 must equal SHA256-derived word 0");
        assert_eq!(w1, PROTO_V2_1, "PROTO_V2_1 must equal SHA256-derived word 1");
        assert!(PROTO_V2_0 < mastercoin_ledger_core::BABY_BEAR_P);
        assert!(PROTO_V2_1 < mastercoin_ledger_core::BABY_BEAR_P);
        // Version separation: v2 words must not collide with v1.
        assert_ne!((PROTO_V2_0, PROTO_V2_1), (PROTO_0, PROTO_1));
    }

    #[test]
    fn proto_v3_inner_constants_pinned_by_recomputation() {
        let (w0, w1) = proto_v3_inner_constants();
        assert_eq!(w0, PROTO_V3_INNER_0);
        assert_eq!(w1, PROTO_V3_INNER_1);
        assert!(PROTO_V3_INNER_0 < mastercoin_ledger_core::BABY_BEAR_P);
        assert!(PROTO_V3_INNER_1 < mastercoin_ledger_core::BABY_BEAR_P);
        assert_ne!((PROTO_V3_INNER_0, PROTO_V3_INNER_1), (PROTO_0, PROTO_1));
        assert_ne!((PROTO_V3_INNER_0, PROTO_V3_INNER_1), (PROTO_V2_0, PROTO_V2_1));
        assert_eq!(
            Some(EXPECTED_INNER_PROOF_DEGREE_BITS),
            expected_batch_proof_degree_bits(1)
        );
    }

    #[test]
    fn proto_v3_agg_constants_pinned_by_recomputation() {
        let (w0, w1) = proto_v3_agg_constants();
        assert_eq!(w0, PROTO_V3_AGG_0);
        assert_eq!(w1, PROTO_V3_AGG_1);
        assert!(PROTO_V3_AGG_0 < mastercoin_ledger_core::BABY_BEAR_P);
        assert!(PROTO_V3_AGG_1 < mastercoin_ledger_core::BABY_BEAR_P);
        assert_ne!((PROTO_V3_AGG_0, PROTO_V3_AGG_1), (PROTO_0, PROTO_1));
        assert_ne!((PROTO_V3_AGG_0, PROTO_V3_AGG_1), (PROTO_V2_0, PROTO_V2_1));
        assert_ne!(
            (PROTO_V3_AGG_0, PROTO_V3_AGG_1),
            (PROTO_V3_INNER_0, PROTO_V3_INNER_1)
        );
    }

    #[test]
    fn proto_v4_constants_pinned_by_recomputation() {
        let (w0, w1) = proto_v4_constants();
        assert_eq!(w0, PROTO_V4_0);
        assert_eq!(w1, PROTO_V4_1);
        assert!(PROTO_V4_0 < mastercoin_ledger_core::BABY_BEAR_P);
        assert!(PROTO_V4_1 < mastercoin_ledger_core::BABY_BEAR_P);
        assert_ne!((PROTO_V4_0, PROTO_V4_1), (PROTO_0, PROTO_1));
        assert_ne!((PROTO_V4_0, PROTO_V4_1), (PROTO_V2_0, PROTO_V2_1));
        assert_ne!((PROTO_V4_0, PROTO_V4_1), (PROTO_V3_INNER_0, PROTO_V3_INNER_1));
        assert_ne!((PROTO_V4_0, PROTO_V4_1), (PROTO_V3_AGG_0, PROTO_V3_AGG_1));
    }

    #[test]
    fn batch_trace_heights_follow_frozen_formula() {
        assert_eq!(batch_trace_height(0), None);
        assert_eq!(batch_trace_height(1), Some(512));
        assert_eq!(batch_trace_height(2), Some(1024)); // 552 -> 1024
        assert_eq!(batch_trace_height(5), Some(2048)); // 1380 -> 2048
        assert_eq!(batch_trace_height(25), Some(8192)); // 6900 -> 8192
        assert_eq!(batch_trace_height(100), Some(32768)); // 27600 -> 32768
        assert_eq!(expected_batch_proof_degree_bits(1), Some(9 + 1));
        assert_eq!(expected_batch_proof_degree_bits(100), Some(15 + 1));
        // Batch FRI query soundness alone clears the 128-bit floor.
        assert!(BATCH_FRI_NUM_QUERIES * BATCH_FRI_LOG_BLOWUP >= 128);
    }

    #[test]
    fn fri_parameters_meet_128_bit_floor() {
        // Query soundness alone (34 * 4 = 136) clears the 128-bit
        // floor before proof-of-work grinding (§2.3).
        assert!(FRI_NUM_QUERIES * FRI_LOG_BLOWUP >= 128);
        assert_eq!(FRI_BATCH_POW_BITS, 0);
        assert_eq!(BATCH_FRI_BATCH_POW_BITS, 16);
        assert_eq!(POSEIDON2_RATE + POSEIDON2_CAPACITY, POSEIDON2_WIDTH);
    }
}
