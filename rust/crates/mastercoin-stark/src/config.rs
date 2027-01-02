//! The pinned Plonky3 stack for Slice P1 (spec §2.3): BabyBear,
//! `BinomialExtensionField<_, 5>` challenges, SHA-256 outer FRI
//! commitments and challenger, and hiding PCS/MMCS on both sides
//! (`HidingFriPcs` + `MerkleTreeHidingMmcs`, §2.2 mandatory ZK
//! wiring). The plain `TwoAdicFriPcs` is never constructed here.

use crate::params::{
    BATCH_FRI_BATCH_POW_BITS, BATCH_FRI_LOG_BLOWUP, BATCH_FRI_LOG_FINAL_POLY_LEN,
    BATCH_FRI_MAX_LOG_ARITY, BATCH_FRI_NUM_QUERIES, BATCH_FRI_QUERY_POW_BITS, FRI_BATCH_POW_BITS,
    FRI_LOG_BLOWUP, FRI_LOG_FINAL_POLY_LEN, FRI_MAX_LOG_ARITY, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS,
    NUM_RANDOM_CODEWORDS,
};
use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_sha256::Sha256;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};

pub type Val = BabyBear;
pub type Challenge = BinomialExtensionField<Val, 5>;

pub type ByteHash = Sha256;
pub type FieldHash = SerializingHasher<ByteHash>;
pub type MyCompress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
pub type ValMmcs =
    MerkleTreeHidingMmcs<Val, u8, FieldHash, MyCompress, StdRng, 2, 32, 4>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
pub type StarkProof = p3_uni_stark::Proof<Config>;

fn build(rng: StdRng) -> Config {
    build_with_fri(
        rng,
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        // v1 batch PoW stays 0 (pre-#960) so existing v1 proofs still verify.
        FRI_BATCH_POW_BITS,
        FRI_QUERY_POW_BITS,
        FRI_MAX_LOG_ARITY,
        FRI_LOG_FINAL_POLY_LEN,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_with_fri(
    mut rng: StdRng,
    log_blowup: usize,
    num_queries: usize,
    batch_pow_bits: usize,
    query_pow_bits: usize,
    max_log_arity: usize,
    log_final_poly_len: usize,
) -> Config {
    // StdRng is not Clone in rand 0.10: derive independent child
    // RNGs from the parent stream for each hiding consumer.
    let rng_challenge = StdRng::from_rng(&mut rng);
    let rng_pcs = StdRng::from_rng(&mut rng);
    let byte_hash = Sha256;
    let field_hash = FieldHash::new(byte_hash);
    let compress = MyCompress::new(byte_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress, 0, rng);
    let challenge_val_mmcs =
        ValMmcs::new(FieldHash::new(Sha256), MyCompress::new(Sha256), 0, rng_challenge);
    let challenge_mmcs = ChallengeMmcs::new(challenge_val_mmcs);
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup,
        log_final_poly_len,
        max_log_arity,
        num_queries,
        batch_proof_of_work_bits: batch_pow_bits,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(dft, val_mmcs, fri_params, NUM_RANDOM_CODEWORDS, rng_pcs);
    let challenger = Challenger::new(HashChallenger::new(Vec::new(), Sha256));
    Config::new(pcs, challenger)
}

/// Prover-side config: hiding randomness comes from the OS CSPRNG,
/// fresh for every proof (T1-C1: a deterministic blinding seed
/// would make two proofs of one witness byte-identical).
pub fn prover_config() -> Config {
    build(StdRng::try_from_rng(&mut SysRng).expect("OS CSPRNG unavailable"))
}

/// Verifier-side config: the hiding RNGs are never sampled on the
/// verification path (salts travel inside the proof), so a fixed
/// seed is safe here and keeps verifier construction total.
pub fn verifier_config() -> Config {
    build(StdRng::seed_from_u64(0))
}

/// Batch (`MCPT` v2) prover config: identical PCS/challenger types
/// as v1 — so the `StarkProof` type is shared — but the batch FRI
/// parameters (`BATCH_FRI_*`: 32x blowup, 26 queries, 16 batch-PoW bits, 16 query-PoW bits).
/// A v1 proof does not verify under this config and vice versa.
pub fn batch_prover_config() -> Config {
    build_with_fri(
        StdRng::try_from_rng(&mut SysRng).expect("OS CSPRNG unavailable"),
        BATCH_FRI_LOG_BLOWUP,
        BATCH_FRI_NUM_QUERIES,
        BATCH_FRI_BATCH_POW_BITS,
        BATCH_FRI_QUERY_POW_BITS,
        BATCH_FRI_MAX_LOG_ARITY,
        BATCH_FRI_LOG_FINAL_POLY_LEN,
    )
}

/// Batch verifier config (fixed RNG seed, as [`verifier_config`]).
pub fn batch_verifier_config() -> Config {
    build_with_fri(
        StdRng::seed_from_u64(0),
        BATCH_FRI_LOG_BLOWUP,
        BATCH_FRI_NUM_QUERIES,
        BATCH_FRI_BATCH_POW_BITS,
        BATCH_FRI_QUERY_POW_BITS,
        BATCH_FRI_MAX_LOG_ARITY,
        BATCH_FRI_LOG_FINAL_POLY_LEN,
    )
}

/// Outer `P3A4` prover config: mandatory hiding ZK (`HidingFriPcs`,
/// OS CSPRNG), 16x blowup (`log_blowup = 4`), 34 queries (`136` bits
/// query soundness >= 128-bit floor), 16-bit batch PoW, 16-bit query PoW.
pub fn p3a4_prover_config() -> Config {
    build_with_fri(
        StdRng::try_from_rng(&mut SysRng).expect("OS CSPRNG unavailable"),
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        BATCH_FRI_BATCH_POW_BITS,
        FRI_QUERY_POW_BITS,
        FRI_MAX_LOG_ARITY,
        FRI_LOG_FINAL_POLY_LEN,
    )
}

/// Outer `P3A4` verifier config (fixed RNG seed, as [`verifier_config`]).
pub fn p3a4_verifier_config() -> Config {
    build_with_fri(
        StdRng::seed_from_u64(0),
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        BATCH_FRI_BATCH_POW_BITS,
        FRI_QUERY_POW_BITS,
        FRI_MAX_LOG_ARITY,
        FRI_LOG_FINAL_POLY_LEN,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_uni_stark::StarkGenericConfig;

    /// Plonky3 0.8.0 has no getter for `FriParameters` inside `HidingFriPcs`.
    /// Read the built value from `Debug`; a format change fails this pin.
    fn built_batch_pow_bits(config: &Config) -> usize {
        let debug = format!("{:?}", config.pcs());
        let marker = "batch_proof_of_work_bits:";
        let start = debug
            .find(marker)
            .expect("built PCS Debug must name batch_proof_of_work_bits")
            + marker.len();
        debug[start..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .expect("batch_proof_of_work_bits digits")
    }

    #[test]
    fn v1_fri_batch_pow_bits_zero_batch_sixteen() {
        assert_eq!(built_batch_pow_bits(&verifier_config()), 0);
        assert_eq!(built_batch_pow_bits(&prover_config()), 0);
        assert_eq!(built_batch_pow_bits(&batch_verifier_config()), 16);
        assert_eq!(built_batch_pow_bits(&batch_prover_config()), 16);
    }
}
