//! Hash-based STARK private transfer on `mastercoin-ledger-core`.
//!
//! Spec: `doc/mastercoin/STARK-PRIVATE-TRANSFER-SPEC.md` (FROZEN).
//! Slice P1 (issue #751, maintainer ruling 21 Dec 2026): the proof
//! engine is Plonky3 pinned `=0.8.0` (`p3-uni-stark` + AIR +
//! hiding FRI PCS + SHA-256 challenger), behind the ledger's
//! existing `PrivateProofVerifier` trait. The hand-rolled field /
//! FRI / prover of the `#750`/`#754` line is deleted, not kept as
//! a second engine. This crate is the ONLY workspace crate with
//! external dependencies, by that ruling. Mainnet stays disabled
//! (`params::private_transfers_activated`), L1 activation parked
//! at `NEVER_ACTIVATED_BLOCK`, epoch carrier stays the 79-byte
//! `MCL1A` OP_RETURN (proofs live in the DA bundle, §3.2).

#![forbid(unsafe_code)]

pub mod address;
pub mod air;
pub mod balance;
pub mod batch_air;
pub mod batch_codec;
pub mod batch_prover;
pub mod batch_verifier;
pub mod config;
pub mod digest;
pub mod ext5_air;
pub mod inner_codec;
pub mod inner_config;
pub mod inner_stark;
pub mod inner_transcript;
pub mod keccak;
pub mod params;
pub mod poseidon2;
pub mod poseidon2_merkle_air;
pub mod proof_inspect;
pub mod prover;
pub mod public_inputs;
pub mod recursive_aggregator;
pub mod recursive_fri_air;
pub mod recursive_ood_air;
pub mod recursive_sponge_air;
pub mod sha256;
pub mod unified_compact_codec;
pub mod unified_recursive_air;
pub mod verifier;
pub mod witness;

pub use address::{
    decode_private_address, decode_private_address_for, encode_private_address, hrp_for_network,
    AddressError, HRP_MAINNET, HRP_REGTEST, HRP_SIGNET, HRP_TESTNET,
};
pub use balance::{
    check_conservation_limbs, check_conservation_u64, check_dummy_amount,
    check_note_asset_binding,
};
pub use batch_codec::{
    decode_batch_proof, encode_batch_proof, parse_batch_proof_degree_bits,
    with_batch_proof_degree_bits, BATCH_PROOF_MAGIC,
};
pub use batch_prover::{prove_private_batch, BatchTransferInput};
pub use batch_verifier::verify_batch_stark_proof;
pub use digest::{join_u32_be, join_u64_be, split_u32_be, split_u64_be, StarkDigest};
pub use inner_codec::{
    decode_inner_proof, encode_inner_proof, parse_inner_proof_degree_bits,
    with_inner_proof_degree_bits, INNER_PROOF_MAGIC,
};
pub use inner_stark::{
    build_inner_public_inputs, prove_inner_private_transfer, verify_inner_batch_parallel,
    verify_inner_private_transfer, InnerBatchVerificationReport,
};
pub use inner_transcript::{extract_and_verify_recursive_witness, RecursiveInnerWitness};
pub use poseidon2_merkle_air::{
    fold_truncated_merkle_path, prove_poseidon2_merkle_batch, truncated_poseidon2_compress,
    verify_poseidon2_merkle_batch, Poseidon2MerkleAir, Poseidon2MerkleClaim,
    Poseidon2MerkleOpening,
};
pub use prover::prove_private_transfer;
pub use recursive_aggregator::{
    compute_aggregate_binding_digest, decode_recursive_aggregate_proof,
    encode_recursive_aggregate_proof, extract_real_inner_merkle_openings,
    prove_recursive_inner_batch, verify_recursive_inner_batch, RecursiveAggregateInnerClaim,
    RecursiveAggregateProof, AGG_PROOF_MAGIC, AGG_PROOF_VERSION, MAX_RECURSIVE_AGG_BATCH,
    MAX_RECURSIVE_AGG_PROOF_BYTES,
};
pub use public_inputs::{account_binding_limbs, build_public_inputs, validate_statement_shape};
pub use recursive_fri_air::{
    build_fri_fold_air_trace, build_fri_fold_periodic_columns, build_fri_fold_public_inputs,
    extract_real_inner_fri_fold_chains, fold_binary_native, fri_fold_trace_height,
    prove_fri_fold_batch, tree_fold_native, verify_fri_fold_batch,
    verify_fri_fold_opening_native, verify_fri_fold_round_native,
    verify_fri_quotient_opening_native, FriFoldAir, FriFoldBatchClaim, FriFoldChainClaim,
    FriFoldExtraction, FriFoldOpening, FriFoldRound, FriQuotientOpening, FriQuotientStep,
    FRI_FOLD_AIR_WIDTH, FRI_FOLD_NUM_PERIODIC, FRI_FOLD_PUBLIC_INPUTS_LEN, MAX_FRI_FOLD_STEPS,
};
pub use recursive_ood_air::{
    extract_inner_ood_claim, prove_recursive_ood_batch, verify_ood_claim_native,
    verify_recursive_ood_batch, RecursiveOodAir, RecursiveOodClaim,
};
pub use recursive_sponge_air::{
    execute_duplex_sponge_native, prove_duplex_sponge_batch, record_inner_proof_sponge_transcript,
    verify_duplex_sponge_batch, DuplexSpongeAir, DuplexSpongeStep, DuplexSpongeTranscript,
};
pub use unified_compact_codec::{
    decode_unified_compact_proof, encode_unified_compact_proof, p3u3_inner_claim_breakdown,
    prove_unified_compact_batch, reconstruct_compact_inner, reconstruct_unified_compact_inners,
    verify_unified_compact_batch, CompactInnerSeed, CompactMerkleOpening, InnerClaimByteBreakdown,
    UnifiedCompactProof, COMPACT_PROOF_MAGIC, COMPACT_PROOF_VERSION, MAX_COMPACT_BATCH,
    MAX_COMPACT_PROOF_BYTES, P3U4_MAGIC, P3U4_VERSION,
};
pub use unified_recursive_air::{
    build_unified_periodic_columns, build_unified_public_inputs, build_unified_trace,
    compute_unified_binding_digest, compute_unified_binding_digest_v4,
    decode_unified_outer_proof, decode_unified_recursive_proof, encode_unified_outer_proof,
    encode_unified_recursive_proof, parse_unified_outer_degree_bits, prove_unified_recursive_batch,
    unified_expected_degree_bits, unified_log_num_quotient_chunks, unified_num_quotient_chunks,
    unified_trace_height, unified_used_rows, verify_unified_recursive_batch,
    with_unified_outer_degree_bits, UnifiedRecursiveAir, UnifiedRecursiveProof,
    BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES, MAX_UNIFIED_BATCH, MAX_UNIFIED_PROOF_BYTES,
    P3U3_MAGIC, UNIFIED_AIR_WIDTH, UNIFIED_NUM_PERIODIC, UNIFIED_PROOF_MAGIC,
    UNIFIED_PROOF_VERSION, UNIFIED_PUBLIC_INPUTS_LEN,
};
pub use verifier::{verify_stark_proof, Plonky3PrivateVerifier};
pub use witness::{
    fold_merkle_path, keypair_from_seed, statement_for_witness, InputNoteWitness, NoteTree,
    OutputNoteWitness, TransferWitness,
};
