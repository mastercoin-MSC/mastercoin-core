//! Proof-transcript inspection for the T1-C1 attack regressions.
//!
//! Deserializes a serialized `StarkProof` and exposes the opened
//! trace evaluations (the out-of-domain `trace_local` /
//! `trace_next` rows) as base-field coefficient lanes, so tests
//! can run the actual witness-recovery attack against the real
//! transcript instead of scanning proof bytes. This exposes only
//! what any verifier (or attacker) already sees in the proof.

use crate::config::{Challenge, StarkProof};
use p3_field::{ExtensionAlgebra, PrimeField32};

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
    let coeffs = x.as_basis_coefficients_slice();
    let mut out = [0u32; 5];
    for (i, c) in coeffs.iter().enumerate().take(5) {
        out[i] = c.as_canonical_u32();
    }
    out
}

/// Parse `proof_bytes` (bincode, as emitted by the prover) and
/// return its opened trace evaluations. `None` on malformed input.
pub fn parse_opened_evaluations(proof_bytes: &[u8]) -> Option<OpenedEvaluations> {
    let proof: StarkProof = bincode::deserialize(proof_bytes).ok()?;
    Some(OpenedEvaluations {
        trace_local: proof.opened_values.trace_local.iter().map(lane).collect(),
        trace_next: proof.opened_values.trace_next.iter().map(lane).collect(),
    })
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
