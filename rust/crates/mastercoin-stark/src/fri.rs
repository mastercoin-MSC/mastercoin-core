//! Domains, DEEP combination, and FRI folding shared by prover and
//! verifier (spec §2.3 parameters: blowup 16, 34 queries handled by
//! the callers, 16-bit grinding handled in the proof flow).
//!
//! Layout facts both sides rely on:
//! - Trace domain `H` (128 points, `omega^i` in row order); the next
//!   row of LDE point `j` is `j + 16 (mod 2048)` because the LDE
//!   generator's 16th power is `omega`.
//! - FRI layer domains are successive squarings; a fold pair is
//!   `(f(x), f(-x))` at positions `(j, j + size/2)`, committed as one
//!   Merkle leaf per pair.
//! - The DEEP combination walks OOD points, then trace columns
//!   (at `z` then `omega*z`), then quotient chunks (at `z`), with
//!   successive powers of `beta`. `deep_combine_coeffs` (prover) and
//!   `deep_eval_at` (verifier) implement the two sides of this one
//!   formula and must never drift.

use crate::air::{LDE_SHIFT, LDE_SIZE, NUM_OOD_POINTS, NUM_QUOTIENT_CHUNKS, TRACE_ROWS, TRACE_WIDTH};
use crate::field::BabyBear;
use crate::poly::{add_scaled, synth_div, Poly};
use crate::sha256::sha256;
use crate::transcript::Transcript;

pub const TRACE_LEAF_TAG: &[u8] = b"MCL1-STARK-v1/trace-leaf";
pub const TRACE_NODE_TAG: &[u8] = b"MCL1-STARK-v1/trace-node";
pub const QUOTIENT_LEAF_TAG: &[u8] = b"MCL1-STARK-v1/quotient-leaf";
pub const QUOTIENT_NODE_TAG: &[u8] = b"MCL1-STARK-v1/quotient-node";
pub const FRI_LEAF_TAG: &[u8] = b"MCL1-STARK-v1/fri-leaf";
pub const FRI_NODE_TAG: &[u8] = b"MCL1-STARK-v1/fri-node";
pub const POW_TAG: &[u8] = b"MCL1-STARK-v1/pow";

pub fn trace_domain() -> Vec<BabyBear> {
    BabyBear::subgroup(TRACE_ROWS)
}

pub fn lde_domain() -> Vec<BabyBear> {
    let shift = BabyBear::new(LDE_SHIFT);
    BabyBear::subgroup(LDE_SIZE).into_iter().map(|x| shift * x).collect()
}

/// FRI domains: `[2048, 1024, 512, 256, 128, 64]` points, each the
/// squares of the first half of the previous one.
pub fn fri_domains() -> Vec<Vec<BabyBear>> {
    let mut domains = vec![lde_domain()];
    while domains.last().expect("nonempty").len() > 64 {
        let prev = domains.last().expect("nonempty");
        let half = prev.len() / 2;
        let next: Vec<BabyBear> = prev[..half].iter().map(|x| *x * *x).collect();
        domains.push(next);
    }
    domains
}

pub fn trace_leaf_hash(row: &[BabyBear], salt: &[u8; 16]) -> [u8; 32] {
    let mut input = Vec::with_capacity(TRACE_LEAF_TAG.len() + 16 + row.len() * 4);
    input.extend_from_slice(TRACE_LEAF_TAG);
    input.extend_from_slice(salt);
    for f in row {
        input.extend_from_slice(&f.to_bytes());
    }
    sha256(&input)
}

pub fn quotient_leaf_hash(row: &[BabyBear]) -> [u8; 32] {
    let mut input = Vec::with_capacity(QUOTIENT_LEAF_TAG.len() + row.len() * 4);
    input.extend_from_slice(QUOTIENT_LEAF_TAG);
    for f in row {
        input.extend_from_slice(&f.to_bytes());
    }
    sha256(&input)
}

pub fn fri_pair_leaf_hash(pair: &[BabyBear; 2]) -> [u8; 32] {
    let mut input = Vec::with_capacity(FRI_LEAF_TAG.len() + 8);
    input.extend_from_slice(FRI_LEAF_TAG);
    input.extend_from_slice(&pair[0].to_bytes());
    input.extend_from_slice(&pair[1].to_bytes());
    sha256(&input)
}

/// Draw an out-of-domain point: outside the trace subgroup, outside
/// the LDE coset, and nonzero. Deterministic in the transcript, so
/// prover and verifier agree.
pub fn next_ood_point(t: &mut Transcript) -> BabyBear {
    let shift_inv = BabyBear::new(LDE_SHIFT).inv();
    loop {
        let z = t.challenge_field();
        if z.is_zero() {
            continue;
        }
        if z.pow(TRACE_ROWS as u64) == BabyBear::ONE {
            continue;
        }
        if (z * shift_inv).pow(LDE_SIZE as u64) == BabyBear::ONE {
            continue;
        }
        return z;
    }
}

/// `(f(x) + f(-x)) / 2 + gamma * (f(x) - f(-x)) / (2x)`.
pub fn fold_pair(fx: BabyBear, f_neg_x: BabyBear, x: BabyBear, gamma: BabyBear) -> BabyBear {
    let two = BabyBear::new(2);
    (fx + f_neg_x) * two.inv() + gamma * (fx - f_neg_x) * (two * x).inv()
}

pub fn fold_evals(evals: &[BabyBear], points: &[BabyBear], gamma: BabyBear) -> Vec<BabyBear> {
    let half = evals.len() / 2;
    let mut out = Vec::with_capacity(half);
    for j in 0..half {
        out.push(fold_pair(evals[j], evals[j + half], points[j], gamma));
    }
    out
}

/// Prover side: the combined DEEP polynomial's coefficients.
pub fn deep_combine_coeffs(
    trace_polys: &[Poly],
    quotient_chunks: &[Poly],
    zs: &[BabyBear],
    omega: BabyBear,
    beta: BabyBear,
) -> Poly {
    debug_assert_eq!(trace_polys.len(), TRACE_WIDTH);
    debug_assert_eq!(quotient_chunks.len(), NUM_QUOTIENT_CHUNKS);
    debug_assert_eq!(zs.len(), NUM_OOD_POINTS);
    let mut g: Poly = vec![BabyBear::ZERO; TRACE_ROWS];
    let mut weight = BabyBear::ONE;
    for z in zs {
        for poly in trace_polys {
            for pt in [*z, omega * *z] {
                let (q, _) = synth_div(poly, pt);
                add_scaled(&mut g, &q, weight);
                weight = weight * beta;
            }
        }
        for chunk in quotient_chunks {
            let (q, _) = synth_div(chunk, *z);
            add_scaled(&mut g, &q, weight);
            weight = weight * beta;
        }
    }
    g
}

/// Verifier side: the combined DEEP polynomial evaluated at an LDE
/// query point, recomputed from the opened rows and OOD values.
pub fn deep_eval_at(
    x: BabyBear,
    trace_row: &[BabyBear],
    quotient_row: &[BabyBear],
    ood_trace: &[[Vec<BabyBear>; 2]],
    ood_quotient: &[Vec<BabyBear>],
    zs: &[BabyBear],
    omega: BabyBear,
    beta: BabyBear,
) -> BabyBear {
    debug_assert_eq!(trace_row.len(), TRACE_WIDTH);
    debug_assert_eq!(quotient_row.len(), NUM_QUOTIENT_CHUNKS);
    let mut acc = BabyBear::ZERO;
    let mut weight = BabyBear::ONE;
    for (t, z) in zs.iter().enumerate() {
        for c in 0..TRACE_WIDTH {
            for (slot, pt) in [(0usize, *z), (1usize, omega * *z)] {
                let y = ood_trace[t][slot][c];
                acc = acc + weight * (trace_row[c] - y) * (x - pt).inv();
                weight = weight * beta;
            }
        }
        for j in 0..NUM_QUOTIENT_CHUNKS {
            let y = ood_quotient[t][j];
            acc = acc + weight * (quotient_row[j] - y) * (x - *z).inv();
            weight = weight * beta;
        }
    }
    acc
}

/// 16-bit query grinding (spec §2.3): `SHA256(POW_TAG || state ||
/// nonce)` must start with two zero bytes.
pub fn pow_ok(transcript_state: &[u8; 32], nonce: u64) -> bool {
    let mut input = Vec::with_capacity(POW_TAG.len() + 32 + 8);
    input.extend_from_slice(POW_TAG);
    input.extend_from_slice(transcript_state);
    input.extend_from_slice(&nonce.to_be_bytes());
    let h = sha256(&input);
    h[0] == 0 && h[1] == 0
}

pub fn grind_pow(transcript_state: &[u8; 32]) -> u64 {
    let mut nonce: u64 = 0;
    loop {
        if pow_ok(transcript_state, nonce) {
            return nonce;
        }
        nonce += 1;
    }
}
