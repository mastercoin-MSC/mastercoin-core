#![forbid(unsafe_code)]
//! Clean-room garbled-circuit benchmark harness (Job 1 of the Gemini
//! garbled-STARK feasibility plan, desk-bridge 20261229-0854).
//!
//! Implemented from the published schemes only: Free-XOR (Kolesnikov–
//! Schneider 2008), Half-Gates (Zahur–Rosulek–Evans, Eurocrypt 2015,
//! 2 ciphertexts = 32 B per AND gate), and a privacy-free half-gate
//! (PFHG, 1 ciphertext = 16 B per AND gate) in which the evaluator is
//! allowed to learn every wire value from the label permute bit and
//! only label *authenticity* is protected — the property a BitVM-style
//! dispute needs, where the circuit inputs become public on challenge
//! anyway. No code was copied from, and nothing depends on, any GPL
//! garbled-verifier implementation.
//!
//! Everything is `std`-only with zero external crates so the harness
//! builds offline, matching the repo's Rust-first rule. This crate is
//! benchmark tooling: it is not consensus code and must not be used to
//! protect funds or private inputs.

pub mod blake3;
pub mod circuit;
pub mod entropy;
pub mod extrapolate;
pub mod field_circuits;
pub mod garble;
pub mod sha256;
pub mod sha256_circuit;
