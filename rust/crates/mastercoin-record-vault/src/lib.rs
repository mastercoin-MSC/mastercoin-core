//! Mastercoin Record Vault — coverage attestation, reserve proof, and
//! underwriter registry (`mastercoin-coverage-proof/v1`).
//!
//! Lane 2, non-consensus, `std`-only. See
//! `doc/mastercoin/COVERAGE-ATTESTATION-SPEC.md`.

pub mod coverage_attestation;
pub mod json;
pub mod l1_anchor;
pub mod reserve_proof;
pub mod underwriter_registry;

pub use coverage_attestation::{
    holder_policy_commitment, sign_coverage_attestation, verify_coverage_attestation,
    verify_coverage_attestation_json, CoverageAttestation, CoverageVerifyRequest, FreshnessAnchor,
    HolderOpening, COVERAGE_ATTEST_TAG, COVERAGE_PROFILE_V1, HOST_CONTROLLED_JSON_KEYS,
    MAX_COVERAGE_HOST_JSON_BYTES, MAX_COVERAGE_PRESENTER_JSON_BYTES, MAX_REVOCATION_BITS_HEX_CHARS,
};
pub use l1_anchor::{
    coverage_state_root, decode_mccv1, encode_mccv1, CoverageL1Anchor, MCCV1_MAGIC, MCCV1_VERSION,
    MCCV1_WIRE_BYTES,
};
pub use reserve_proof::{
    compute_reserve_commitment, sign_reserve_proof, verify_reserve_proof, ReserveProof,
    RESERVE_PROOF_TAG,
};
pub use underwriter_registry::{
    bitmap_merkle_root, sign_revocation_bitmap, RevocationBitmap, UnderwriterRegistry,
    MAX_REVOCATION_BITS, REVOCATION_BITMAP_TAG,
};
