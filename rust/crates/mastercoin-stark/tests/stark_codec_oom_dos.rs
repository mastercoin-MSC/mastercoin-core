//! Adversarial regression tests for the remote uncatchable OOM/abort
//! DoS in the `P3B2` (`batch_codec`) and `P3I3` (`inner_codec`)
//! decoders (Gemini independent QA BLOCK on PRs #824/#825).
//!
//! Root cause: the decoders only checked the remaining *byte* budget
//! (`ensure_bytes(count * item_size)`) before allocating nested
//! `Vec`s. When an inner dimension is zero the product collapses to
//! 0 and the check passes vacuously, while the loops still allocate
//! one `Vec` header (24 B) — or a `Vec::with_capacity(inner)` — per
//! outer element. A ~138 KiB crafted payload could therefore force
//! ~98 GiB of allocation and abort the process (uncatchable by
//! `catch_unwind`).
//!
//! These tests build byte-exact payloads for all three reported
//! zero-element vectors against BOTH codecs and assert the decoder
//! fails fast with `LedgerError::InvalidStarkProof`. They also pin
//! scale-safe variants that the vulnerable decoder accepted (`Ok`)
//! but a capped decoder must refuse, plus a positive control that a
//! structurally in-bounds synthetic payload still decodes.
//!
//! The two wire layouts are byte-identical apart from the magic
//! (batch digests are 32 raw bytes; inner digests are 8 BabyBear
//! lanes = 32 bytes; zero is a canonical field element), so one
//! builder serves both.

use mastercoin_ledger_core::LedgerError;
use mastercoin_stark::batch_air::WIDTH;
use mastercoin_stark::batch_codec::{decode_batch_proof, BATCH_PROOF_MAGIC};
use mastercoin_stark::inner_codec::{decode_inner_proof, INNER_PROOF_MAGIC};
use mastercoin_stark::params::{BATCH_FRI_NUM_QUERIES, MAX_INNER_STARK_PROOF_BYTES};

const EXT_DEG: usize = 5;
const VAL_BYTES: usize = 4;
const CHALLENGE_BYTES: usize = EXT_DEG * VAL_BYTES;
const NUM_RANDOM_CODEWORDS: usize = 5;
const HIDING_SALT_LEN: usize = 4;

fn push_u8(buf: &mut Vec<u8>, v: usize) {
    buf.push(u8::try_from(v).expect("u8 count"));
}

fn push_u16(buf: &mut Vec<u8>, v: usize) {
    buf.extend_from_slice(&u16::try_from(v).expect("u16 count").to_le_bytes());
}

fn push_zeros(buf: &mut Vec<u8>, n: usize) {
    buf.resize(buf.len() + n, 0);
}

/// Hiding multiproof section: `u16 num_queries, u8 num_mats`,
/// `num_queries * num_mats * HIDING_SALT_LEN` vals, `u16 num_siblings`,
/// 32 bytes per sibling. Callers pass small salt volumes except when
/// a zero dimension makes the salt volume zero (the attack shape).
fn push_hiding(buf: &mut Vec<u8>, num_queries: usize, num_mats: usize, num_siblings: usize) {
    push_u16(buf, num_queries);
    push_u8(buf, num_mats);
    push_zeros(buf, num_queries * num_mats * HIDING_SALT_LEN * VAL_BYTES);
    push_u16(buf, num_siblings);
    push_zeros(buf, num_siblings * 32);
}

/// Everything before the FRI `input_openings` section, with the
/// quotient-chunk dimensions left to the caller.
fn push_prefix(buf: &mut Vec<u8>, magic: &[u8; 4], num_chunks: usize, chunk_cols: usize) {
    buf.extend_from_slice(magic);
    push_u8(buf, 10); // degree_bits
    push_zeros(buf, VAL_BYTES); // ood_pow_witness
    push_zeros(buf, 3 * 32); // trace / quotient / random caps
    push_zeros(buf, WIDTH * 2 * CHALLENGE_BYTES); // trace_local + trace_next
    push_u8(buf, num_chunks);
    push_u8(buf, chunk_cols);
    push_zeros(buf, num_chunks * chunk_cols * CHALLENGE_BYTES);
    push_zeros(buf, NUM_RANDOM_CODEWORDS * CHALLENGE_BYTES); // random evals
    push_u8(buf, 0); // num_rand_rounds
    push_zeros(buf, VAL_BYTES); // batch_pow_witness
    push_u8(buf, 0); // num commit-phase commits
    push_u8(buf, 0); // num commit PoW witnesses
}

/// Commit-phase openings + final poly + query PoW witness (the tail
/// after `input_openings`).
fn push_tail(buf: &mut Vec<u8>, steps: &[(usize, usize)], final_poly_len: usize) {
    push_u8(buf, steps.len());
    for &(num_queries, sib_per_q) in steps {
        push_u16(buf, num_queries);
        push_u8(buf, sib_per_q);
        push_zeros(buf, num_queries * sib_per_q * CHALLENGE_BYTES);
        push_hiding(buf, 0, 0, 0);
    }
    push_u16(buf, final_poly_len);
    push_zeros(buf, final_poly_len * CHALLENGE_BYTES);
    push_zeros(buf, VAL_BYTES); // query_pow_witness
}

/// One `input_openings` batch with rectangular opened values followed
/// by the given hiding multiproof shape.
fn push_input_batch(
    buf: &mut Vec<u8>,
    num_queries: usize,
    mat_widths: &[usize],
    hiding: (usize, usize, usize),
) {
    push_u16(buf, num_queries);
    push_u8(buf, mat_widths.len());
    for &mw in mat_widths {
        push_u16(buf, mw);
    }
    let row_vals: usize = mat_widths.iter().sum();
    push_zeros(buf, num_queries * row_vals * VAL_BYTES);
    push_hiding(buf, hiding.0, hiding.1, hiding.2);
}

fn assert_both_reject(payload_for: impl Fn(&[u8; 4]) -> Vec<u8>) {
    let batch = payload_for(&BATCH_PROOF_MAGIC);
    assert!(
        batch.len() <= MAX_INNER_STARK_PROOF_BYTES,
        "attack payload must stay under the proof byte cap ({} bytes)",
        batch.len()
    );
    assert_eq!(
        decode_batch_proof(&batch).err(),
        Some(LedgerError::InvalidStarkProof),
        "P3B2 decoder must fail fast on the OOM-bomb payload"
    );
    let inner = payload_for(&INNER_PROOF_MAGIC);
    assert!(inner.len() <= MAX_INNER_STARK_PROOF_BYTES);
    assert_eq!(
        decode_inner_proof(&inner).err(),
        Some(LedgerError::InvalidStarkProof),
        "P3I3 decoder must fail fast on the OOM-bomb payload"
    );
}

/// Vector 1 (exact Gemini shape): `num_input_batches = 255`,
/// `num_queries = 65535`, `num_mats = 255`, `mat_widths = [0; 255]`.
/// `row_vals_sum = 0` collapses `ensure_bytes(0, 4)`; the vulnerable
/// decoder then allocates 65,535 x 255 `Vec` headers per batch
/// (~382 MiB x 255 batches ~= 98 GiB) from a ~138 KiB payload.
#[test]
fn oom_vector1_input_openings_zero_mat_widths_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 255);
        for _ in 0..255 {
            push_input_batch(&mut buf, 65_535, &[0usize; 255], (0, 0, 0));
        }
        push_tail(&mut buf, &[], 0);
        buf
    });
}

/// Vector 2: `commit_phase_openings` with `sib_per_q = 0`. The
/// vulnerable decoder allocates 65,535 empty `Vec` headers per step
/// across 255 steps (~401 MB) while `ensure_bytes(0, 20)` passes.
#[test]
fn oom_vector2_commit_phase_zero_sib_per_q_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 0); // no input batches
        push_tail(&mut buf, &[(65_535, 0); 255], 0);
        buf
    });
}

/// Vector 3: `read_hiding_multiproof` with `num_mats = 0`. The
/// vulnerable decoder allocates 65,535 empty salt `Vec` headers per
/// multiproof; repeated over 255 input batches this reaches
/// hundreds of MB while `ensure_bytes(0, 4)` passes.
#[test]
fn oom_vector3_hiding_multiproof_zero_num_mats_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 255);
        for _ in 0..255 {
            push_input_batch(&mut buf, 0, &[], (65_535, 0, 0));
        }
        push_tail(&mut buf, &[], 0);
        buf
    });
}

/// Scale-safe discriminator for vector 1: a *complete* payload with
/// zero matrix widths. The vulnerable decoder returned `Ok` here
/// (allocation is tiny at this scale); the capped decoder must
/// refuse the zero inner dimension.
#[test]
fn zero_mat_width_small_payload_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 1);
        push_input_batch(&mut buf, 2, &[0], (2, 1, 0));
        push_tail(&mut buf, &[], 0);
        buf
    });
}

/// Scale-safe discriminator for vector 2: complete payload with
/// `sib_per_q = 0` but `num_queries > 0`.
#[test]
fn zero_sib_per_q_small_payload_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 0);
        push_tail(&mut buf, &[(2, 0)], 0);
        buf
    });
}

/// Scale-safe discriminator for vector 3: complete payload whose
/// hiding multiproof claims queries but zero matrices.
#[test]
fn zero_hiding_num_mats_small_payload_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 1);
        push_input_batch(&mut buf, 1, &[1], (2, 0, 0));
        push_tail(&mut buf, &[], 0);
        buf
    });
}

/// Over-cap query count: `BATCH_FRI_NUM_QUERIES + 1` queries in a
/// complete, otherwise in-bounds payload. The vulnerable decoder
/// accepted any `u16`; the capped decoder must refuse before
/// allocating the opened-values table.
#[test]
fn over_cap_num_queries_rejected() {
    let q = BATCH_FRI_NUM_QUERIES + 1;
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 0, 0);
        push_u8(&mut buf, 1);
        push_input_batch(&mut buf, q, &[1], (q, 1, 0));
        push_tail(&mut buf, &[], 0);
        buf
    });
}

/// Quotient chunks with a zero column count but a non-zero chunk
/// count follow the same zero-element pattern; refuse them too.
#[test]
fn zero_chunk_cols_rejected() {
    assert_both_reject(|magic| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 2, 0);
        push_u8(&mut buf, 0);
        push_tail(&mut buf, &[], 0);
        buf
    });
}

/// Positive control: a synthetic payload with every count at or
/// under the protocol caps and every inner dimension non-zero must
/// still decode in both codecs (the caps must not reject honest
/// shapes; semantic proof validity is the verifier's job, not the
/// codec's).
#[test]
fn in_bounds_synthetic_payload_still_decodes() {
    let q = BATCH_FRI_NUM_QUERIES;
    let build = |magic: &[u8; 4]| {
        let mut buf = Vec::new();
        push_prefix(&mut buf, magic, 1, 1);
        push_u8(&mut buf, 1);
        push_input_batch(&mut buf, q, &[WIDTH, 1], (q, 2, 1));
        push_tail(&mut buf, &[(q, 1), (q, 7)], 1);
        buf
    };
    let batch = build(&BATCH_PROOF_MAGIC);
    let proof = decode_batch_proof(&batch).expect("in-bounds P3B2 payload must decode");
    assert_eq!(proof.opening_proof.1.input_openings.len(), 1);
    assert_eq!(
        proof.opening_proof.1.input_openings[0].opened_values.len(),
        q
    );
    let inner = build(&INNER_PROOF_MAGIC);
    let proof = decode_inner_proof(&inner).expect("in-bounds P3I3 payload must decode");
    assert_eq!(proof.opening_proof.1.input_openings.len(), 1);
    assert_eq!(
        proof.opening_proof.1.input_openings[0].opened_values.len(),
        q
    );
}
