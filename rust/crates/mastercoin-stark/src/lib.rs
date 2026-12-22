//! Hash-based STARK private transfer on `mastercoin-ledger-core`.
//!
//! Spec: `doc/mastercoin/STARK-PRIVATE-TRANSFER-SPEC.md` (FROZEN,
//! Slice A). 100% hash-based — `Poseidon2` in-circuit, `SHA-256` outer
//! FRI, no elliptic curves, no lattices, no trusted setup — parked
//! behind `NEVER_ACTIVATED_BLOCK`.
//!
//! Slice A scope in this crate (all `std`-only, like the rest of the
//! workspace):
//!
//! - `digest`: canonical `StarkDigest` anti-aliasing + 16-bit limbs.
//! - `params`: frozen protocol/FRI/Poseidon2 parameters and the exact
//!   `Plonky3 =0.8.0` pin recorded for Slice B.
//! - `public_inputs`: the frozen 69-element public-input layout.
//! - `balance`: carry-ripple conservation + dummy/asset rules
//!   mirroring AIR constraints 1 and 5.
//! - `verifier`: the fail-closed `Plonky3PrivateVerifier` skeleton.
//!   Slice B replaces its internals with the real Plonky3 prover and
//!   verifier; the `PrivateProofVerifier` boundary in
//!   `mastercoin-ledger-core` does not change.

pub mod balance;
pub mod digest;
pub mod params;
pub mod public_inputs;
pub mod sha256;
pub mod verifier;

pub use balance::{check_conservation_limbs, check_conservation_u64, check_dummy_amount, check_note_asset_binding};
pub use digest::{join_u32_be, join_u64_be, split_u32_be, split_u64_be, StarkDigest};
pub use public_inputs::{account_binding_limbs, build_public_inputs};
pub use verifier::Plonky3PrivateVerifier;
