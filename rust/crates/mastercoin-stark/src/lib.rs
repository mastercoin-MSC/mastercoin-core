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
#[cfg(feature = "prover")]
pub mod air;
pub mod balance;
#[cfg(feature = "prover")]
pub mod batch_air;
#[cfg(feature = "prover")]
pub mod batch_codec;
#[cfg(feature = "prover")]
pub mod batch_prover;
#[cfg(feature = "prover")]
pub mod batch_verifier;
#[cfg(feature = "prover")]
pub mod config;
pub mod digest;
#[cfg(feature = "prover")]
pub mod ext5_air;
#[cfg(feature = "prover")]
pub mod fold_tree;
#[cfg(feature = "prover")]
mod fold_tree_ood;
#[cfg(feature = "prover")]
pub mod inner_codec;
#[cfg(feature = "prover")]
pub mod inner_config;
#[cfg(feature = "prover")]
pub mod inner_stark;
#[cfg(feature = "prover")]
pub mod inner_transcript;
pub mod keccak;
pub mod params;
pub mod poseidon2;
#[cfg(feature = "prover")]
pub mod poseidon2_merkle_air;
#[cfg(feature = "prover")]
pub mod proof_inspect;
#[cfg(feature = "prover")]
pub mod prover;
#[cfg(feature = "prover")]
pub mod public_inputs;
#[cfg(feature = "prover")]
pub mod recursive_aggregator;
#[cfg(feature = "prover")]
pub mod recursive_fri_air;
#[cfg(feature = "prover")]
pub mod recursive_ood_air;
#[cfg(feature = "prover")]
pub mod recursive_sponge_air;
pub mod sha256;
#[cfg(feature = "prover")]
pub mod verifier;
#[cfg(feature = "prover")]
pub mod verifier_mmcs;
#[cfg(feature = "prover")]
pub mod verifier_ood_eval;
pub mod witness;

pub use address::{
    decode_private_address, decode_private_address_for, encode_private_address,
    encode_private_mcqr_address, from_unified_network, hrp_for_network, to_unified_network,
    AddressError, McqrScheme, UnifiedAddress, UnifiedNetwork, UnifiedReceiver, HRP_MAINNET,
    HRP_REGTEST, HRP_SIGNET, HRP_TESTNET,
};
pub use balance::{
    check_conservation_limbs, check_conservation_u64, check_dummy_amount,
    check_note_asset_binding,
};
#[cfg(feature = "prover")]
pub use batch_codec::{
    decode_batch_proof, encode_batch_proof, parse_batch_proof_degree_bits,
    with_batch_proof_degree_bits, BATCH_PROOF_MAGIC,
};
#[cfg(feature = "prover")]
pub use batch_prover::{prove_private_batch, BatchTransferInput};
#[cfg(feature = "prover")]
pub use batch_verifier::verify_batch_stark_proof;
pub use digest::{join_u32_be, join_u64_be, split_u32_be, split_u64_be, StarkDigest};
#[cfg(feature = "prover")]
pub use fold_tree::{
    build_p3a4_public_inputs, compute_statements_merkle_root, decode_p3a4_proof,
    empty_statement_node, encode_p3a4_proof, expected_p3a4_degree_bits, expected_p3a4_slot_count,
    expected_p3a4_trace_height, fold_statement_pair, prove_p3a4_folded_batch, statement_digest,
    verify_p3a4_folded_batch, verify_statements_merkle_root, InnerVerifierAir, P3a4Proof,
    EXPECTED_INNER_VERIFIER_DEGREE_BITS, EXPECTED_INNER_VERIFIER_TRACE_HEIGHT, FOLD_PROOF_MAGIC,
    FOLD_PROOF_VERSION, INNER_VERIFIER_WIDTH, MAX_P3A4_DIRECT_LEAVES, MAX_P3A4_PROOF_BYTES,
    P3A4_PUBLIC_INPUTS_LEN,
};
#[cfg(feature = "prover")]
pub use inner_codec::{
    decode_inner_proof, encode_inner_proof, parse_inner_proof_degree_bits,
    with_inner_proof_degree_bits, INNER_PROOF_MAGIC,
};
#[cfg(feature = "prover")]
pub use inner_stark::{
    build_inner_public_inputs, prove_inner_private_transfer, verify_inner_batch_parallel,
    verify_inner_private_transfer, InnerBatchVerificationReport,
};
#[cfg(feature = "prover")]
pub use inner_transcript::{extract_and_verify_recursive_witness, RecursiveInnerWitness};
#[cfg(feature = "prover")]
pub use poseidon2_merkle_air::{
    fold_truncated_merkle_path, prove_poseidon2_merkle_batch, truncated_poseidon2_compress,
    verify_poseidon2_merkle_batch, Poseidon2MerkleAir, Poseidon2MerkleClaim,
    Poseidon2MerkleOpening,
};
#[cfg(feature = "prover")]
pub use prover::prove_private_transfer;
#[cfg(feature = "prover")]
pub use recursive_aggregator::{
    compute_aggregate_binding_digest, decode_recursive_aggregate_proof,
    encode_recursive_aggregate_proof, extract_real_inner_merkle_openings,
    prove_recursive_inner_batch, verify_inner_cross_binding, verify_recursive_inner_batch,
    RecursiveAggregateInnerClaim, RecursiveAggregateProof, AGG_PROOF_MAGIC, AGG_PROOF_VERSION,
    EXPECTED_INNER_FRI_LOG_ARITIES, EXPECTED_INNER_MERKLE_DEPTH, EXPECTED_INNER_QUOTIENT_CHUNKS,
    MAX_RECURSIVE_AGG_BATCH, MAX_RECURSIVE_AGG_PROOF_BYTES,
};
#[cfg(feature = "prover")]
pub use public_inputs::{account_binding_limbs, build_public_inputs, validate_statement_shape};
#[cfg(feature = "prover")]
pub use recursive_fri_air::{
    build_fri_fold_air_trace, build_fri_fold_periodic_columns, build_fri_fold_public_inputs,
    extract_real_inner_fri_fold_chains, fold_binary_native, fri_fold_trace_height,
    prove_fri_fold_batch, tree_fold_native, verify_fri_fold_batch,
    verify_fri_fold_opening_native, verify_fri_fold_round_native,
    verify_fri_quotient_opening_native, FriFoldAir, FriFoldBatchClaim, FriFoldChainClaim,
    FriFoldExtraction, FriFoldOpening, FriFoldRound, FriFoldRoundClaim, FriQuotientOpening,
    FriQuotientStep, FRI_FOLD_AIR_WIDTH, FRI_FOLD_NUM_PERIODIC, FRI_FOLD_PUBLIC_INPUTS_LEN,
    MAX_FRI_FOLD_STEPS,
};
#[cfg(feature = "prover")]
pub use recursive_ood_air::{
    extract_inner_ood_claim, prove_recursive_ood_batch, verify_ood_claim_native,
    verify_recursive_ood_batch, RecursiveOodAir, RecursiveOodClaim,
};
#[cfg(feature = "prover")]
pub use recursive_sponge_air::{
    execute_duplex_sponge_native, prove_duplex_sponge_batch, record_inner_proof_sponge_transcript,
    verify_duplex_sponge_batch, DuplexSpongeAir, DuplexSpongeStep, DuplexSpongeTranscript,
};
#[cfg(feature = "prover")]
pub use verifier::{verify_stark_proof, Plonky3PrivateVerifier};
#[cfg(feature = "prover")]
pub use verifier_mmcs::{
    build_mmcs_verification_trace, padding_free_sponge_hash, verify_all_p3i3_mmcs_openings,
    verify_mmcs_verification_witness, verify_p3i3_mmcs_with_query_indices,
    verify_single_mmcs_opening, MmcsOpeningWitness, MmcsStepKind, MmcsTraceStep,
    MmcsVerificationTrace, P3i3MmcsVerification, MMCS_LEAF_HASH_PERMS_PER_OPENING,
    MMCS_LEAF_PREIMAGE_LENS, MMCS_MODE_LEAF_HASH, MMCS_MODE_MERKLE, MMCS_MODE_PAD,
    MMCS_NUM_COMMIT_TREES, MMCS_NUM_INPUT_TREES, MMCS_NUM_TREES, MMCS_TOTAL_OPENINGS,
    MMCS_TRACE_WIDTH, MMCS_TREE_DEPTHS, MMCS_TREE_INDEX_SHIFTS,
};
#[cfg(feature = "prover")]
pub use verifier_ood_eval::{
    eval_batch_transfer_ood, eval_batch_transfer_ood_at_selectors, BATCH_TRANSFER_NUM_CONSTRAINTS,
};
pub use witness::{
    fold_merkle_path, keypair_from_seed, statement_for_witness, InputNoteWitness, NoteTree,
    OutputNoteWitness, TransferWitness,
};
