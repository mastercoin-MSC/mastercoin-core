//! Proof-transcript inspection for the T1-C1 attack regressions.
//!
//! Deserializes a serialized `StarkProof` and exposes the opened
//! trace evaluations (the out-of-domain `trace_local` /
//! `trace_next` rows) as base-field coefficient lanes, so tests
//! can run the actual witness-recovery attack against the real
//! transcript instead of scanning proof bytes. This exposes only
//! what any verifier (or attacker) already sees in the proof.

use crate::config::{Challenge, StarkProof, Val};
use bincode::Options;
use mastercoin_ledger_core::MAX_STARK_PROOF_BYTES;
use p3_field::{BasedVectorSpace, PrimeField32};

/// Deserialize with the verifier's bounds: this module is
/// public, so its parsers may meet untrusted bytes. Without a
/// limit, a crafted length prefix drives attacker-sized
/// allocations before any check runs; cap the input first,
/// then decode with the prover's fixint flavor and no
/// trailing bytes — exactly `verifier.rs`.
fn deserialize_bounded(proof_bytes: &[u8]) -> Option<StarkProof> {
    if proof_bytes.len() > MAX_STARK_PROOF_BYTES {
        return None;
    }
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_STARK_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(proof_bytes)
        .ok()
}

/// One opened evaluation: the 5 BabyBear basis coefficients of a
/// `BinomialExtensionField<_, 5>` challenge element, canonical u32.
pub type OpenedLane = [u32; 5];

/// The opened trace rows carried by a proof, column-indexed to
/// match the AIR column layout in `crate::air`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedEvaluations {
    pub trace_local: Vec<OpenedLane>,
    pub trace_next: Vec<OpenedLane>,
}

fn lane(x: &Challenge) -> OpenedLane {
    let coeffs = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(x);
    let mut out = [0u32; 5];
    for (i, c) in coeffs.iter().enumerate().take(5) {
        out[i] = c.as_canonical_u32();
    }
    out
}

/// Parse `proof_bytes` (bincode, as emitted by the prover) and
/// return its opened trace evaluations. `None` on malformed input.
pub fn parse_opened_evaluations(proof_bytes: &[u8]) -> Option<OpenedEvaluations> {
    let proof = deserialize_bounded(proof_bytes)?;
    Some(OpenedEvaluations {
        trace_local: proof.opened_values.trace_local.iter().map(lane).collect(),
        // `trace_next` is optional in p3-uni-stark 0.8.0 (absent
        // only for AIRs without transition constraints); this AIR
        // has them, so an absent row surfaces as an empty vector
        // and the attack test's width assertion catches it.
        trace_next: proof
            .opened_values
            .trace_next
            .as_ref()
            .map(|row| row.iter().map(lane).collect())
            .unwrap_or_default(),
    })
}

/// The `degree_bits` a serialized proof claims (Plonky3 v0.8.0:
/// `log2(trace height) + is_zk`, i.e. 8 for this crate's 128-row
/// trace under `HidingFriPcs`; see `params::ZK_DEGREE_BITS_OFFSET`).
/// `None` on malformed input. Lets the B-2 height-pin regression
/// assert what an honest proof carries and what a truncated-trace
/// forgery would have to claim.
pub fn parse_degree_bits(proof_bytes: &[u8]) -> Option<usize> {
    Some(deserialize_bounded(proof_bytes)?.degree_bits)
}

/// Re-serialize `proof_bytes` with its `degree_bits` replaced.
/// Attack-regression helper for B-2: a proof that is otherwise
/// the honest transcript but claims a different trace height
/// must be refused by `verify_stark_proof`'s explicit pin.
/// Encoding matches the prover/verifier (bincode fixint).
pub fn with_degree_bits(proof_bytes: &[u8], degree_bits: usize) -> Option<Vec<u8>> {
    let mut proof = deserialize_bounded(proof_bytes)?;
    proof.degree_bits = degree_bits;
    bincode::options().with_fixint_encoding().serialize(&proof).ok()
}

/// A base-field value read from an opened lane, if the lane lies
/// in the base field (all extension coefficients above 0 vanish).
/// The tx-loop Pass 1 recovery needs exactly this: it treated
/// opened rows as raw trace rows of base-field witness lanes.
pub fn base_value(lane: &OpenedLane) -> Option<u32> {
    if lane[1..].iter().all(|&c| c == 0) {
        Some(lane[0])
    } else {
        None
    }
}
