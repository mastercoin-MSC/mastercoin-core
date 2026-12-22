//! Hash-based STARK private transfer on `mastercoin-ledger-core`.
//!
//! Spec: `doc/mastercoin/STARK-PRIVATE-TRANSFER-SPEC.md` (FROZEN,
//! Slice A). 100% hash-based — `Poseidon2` in-circuit, `SHA-256` outer
//! FRI, no elliptic curves, no lattices, no trusted setup — parked
//! behind `NEVER_ACTIVATED_BLOCK`.
//!
//! Slice B (#751) completes the proof system, all `std`-only like
//! the rest of the workspace (zero external crates; see the
//! `poseidon2` module docs for how the spec's Plonky3 recommendation
//! maps onto this from-scratch implementation):
//!
//! - `field` / `poly`: BabyBear arithmetic and dense polynomials.
//! - `keccak`: SHAKE256 for secret-key derivation.
//! - `poseidon2`: the SAFE-domain-separated hashes of §1.2.
//! - `air`: the unified 2-in/2-out AIR (§2.2) — one constraint
//!   evaluator shared by prover and verifier, plus trace execution.
//! - `fri` / `merkle` / `transcript` / `proof`: FRI over SHA-256
//!   commitments (§2.3 parameters), DEEP out-of-domain opening, and
//!   the fixed-size proof wire format.
//! - `prover` / `verifier`: the real prover and verifier; the
//!   verifier implements `PrivateProofVerifier` for the ledger.
//! - `witness`: note witnesses, statement derivation, sparse tree.
//! - `address`: Bech32m `mscp1`/`tmscp1` private addresses (§5).
//! - `rehearsal`: the end-to-end signet/regtest rehearsal flow.
//!
//! Slice A modules kept as frozen: `digest`, `params`,
//! `public_inputs`, `balance`, `sha256`.
//!
//! Mainnet stays disabled (`params::private_transfers_activated`)
//! behind issue #306 and the Slice C audit.

#![forbid(unsafe_code)]

pub mod address;
pub mod air;
pub mod balance;
pub mod digest;
pub mod field;
pub mod fri;
pub mod keccak;
pub mod merkle;
pub mod params;
pub mod poly;
pub mod poseidon2;
pub mod proof;
pub mod prover;
pub mod public_inputs;
pub mod rehearsal;
pub mod rng;
pub mod sha256;
pub mod transcript;
pub mod verifier;
pub mod witness;

pub use address::{
    decode_private_address, decode_private_address_for, encode_private_address, AddressError,
    PrivateAddressClass,
};
pub use balance::{check_conservation_limbs, check_conservation_u64, check_dummy_amount, check_note_asset_binding};
pub use digest::{join_u32_be, join_u64_be, split_u32_be, split_u64_be, StarkDigest};
pub use field::BabyBear;
pub use prover::prove_private_transfer;
pub use public_inputs::{account_binding_limbs, build_public_inputs};
pub use rehearsal::{run_rehearsal, RehearsalTranscript};
pub use verifier::{verify_stark_proof, Plonky3PrivateVerifier};
pub use witness::{
    fold_merkle_path, keypair_from_seed, statement_for_witness, InputNoteWitness, NoteTree,
    OutputNoteWitness, TransferWitness,
};
