//! Recursion-friendly `Poseidon2BabyBear<24>`-FRI Plonky3 stack for
//! Phase 2B-1 zero-trust multi-user inner STARK proofs (`MCPT` v3,
//! `STARK-BATCHING-DESIGN` §0 & §6).
//!
//! Uses `Poseidon2BabyBear<24>` (`PaddingFreeSponge` +
//! `TruncatedPermutation` + `DuplexChallenger`) for FRI commitments
//! and Fiat-Shamir challenges instead of SHA-256:
//! - ~3-5x faster client-side proving on user devices (secrets never
//!   leave the device).
//! - ~30x cheaper algebraic verification inside Phase 2B-2's outer
//!   `AggregateVerifierAir` recursive verifier.
//! - Retains mandatory zero-knowledge (`HidingFriPcs` +
//!   `MerkleTreeHidingMmcs`, `NUM_RANDOM_CODEWORDS = 5`, OS CSPRNG)
//!   and the 138-bit conjectured PQ soundness FRI parameters
//!   (32x blowup, 26 queries, 16-bit query PoW).

use crate::config::{Challenge, Dft, Val};
use crate::params::{
    BATCH_FRI_LOG_BLOWUP, BATCH_FRI_LOG_FINAL_POLY_LEN, BATCH_FRI_MAX_LOG_ARITY,
    BATCH_FRI_NUM_QUERIES, BATCH_FRI_QUERY_POW_BITS, NUM_RANDOM_CODEWORDS,
};
use p3_baby_bear::{default_babybear_poseidon2_24, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::{StdRng, SysRng};
use rand::SeedableRng;

pub type InnerPerm = Poseidon2BabyBear<24>;
pub type InnerFieldHash = PaddingFreeSponge<InnerPerm, 24, 16, 8>;
pub type InnerCompress = TruncatedPermutation<InnerPerm, 2, 8, 24>;
pub type InnerValMmcs =
    MerkleTreeHidingMmcs<Val, Val, InnerFieldHash, InnerCompress, StdRng, 2, 8, 4>;
pub type InnerChallengeMmcs = ExtensionMmcs<Val, Challenge, InnerValMmcs>;
pub type InnerPcs = HidingFriPcs<Val, Dft, InnerValMmcs, InnerChallengeMmcs, StdRng>;
pub type InnerChallenger = DuplexChallenger<Val, InnerPerm, 24, 16>;
pub type InnerConfig = StarkConfig<InnerPcs, Challenge, InnerChallenger>;
pub type InnerStarkProof = p3_uni_stark::Proof<InnerConfig>;

fn build_inner(mut rng: StdRng) -> InnerConfig {
    let rng_challenge = StdRng::from_rng(&mut rng);
    let rng_pcs = StdRng::from_rng(&mut rng);
    let perm = default_babybear_poseidon2_24();
    let hash = InnerFieldHash::new(perm.clone());
    let compress = InnerCompress::new(perm.clone());
    let val_mmcs = InnerValMmcs::new(hash.clone(), compress.clone(), 0, rng);
    let challenge_val_mmcs = InnerValMmcs::new(hash, compress, 0, rng_challenge);
    let challenge_mmcs = InnerChallengeMmcs::new(challenge_val_mmcs);
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup: BATCH_FRI_LOG_BLOWUP,
        log_final_poly_len: BATCH_FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: BATCH_FRI_MAX_LOG_ARITY,
        num_queries: BATCH_FRI_NUM_QUERIES,
        batch_proof_of_work_bits: crate::params::BATCH_FRI_BATCH_POW_BITS,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: BATCH_FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = InnerPcs::new(dft, val_mmcs, fri_params, NUM_RANDOM_CODEWORDS, rng_pcs);
    let challenger = InnerChallenger::new(perm);
    InnerConfig::new(pcs, challenger)
}

/// Client-side inner prover config: fresh OS CSPRNG hiding randomness
/// per proof so two proofs of one witness never match byte-for-byte.
pub fn inner_prover_config() -> InnerConfig {
    build_inner(StdRng::try_from_rng(&mut SysRng).expect("OS CSPRNG unavailable"))
}

/// Verifier-side inner config (fixed RNG seed; hiding salts travel inside the proof).
pub fn inner_verifier_config() -> InnerConfig {
    build_inner(StdRng::seed_from_u64(0))
}
