//! Compact canonical `P3I3` proof codec for Phase 2B-1
//! `Poseidon2BabyBear<24>`-FRI inner STARK proofs (`InnerStarkProof`).
//!
//! Mirrors `batch_codec.rs` (`P3B2`) with 8-element canonical BabyBear
//! Poseidon2 digests (`[Val; 8]` = 32 B) instead of 32-byte SHA-256
//! digests:
//! - Magic `"P3I3"` (4 B) — strictly domain-separated from v1 `bincode`
//!   and v2 `"P3B2"` proofs.
//! - Every `Val` (including every lane of every Poseidon2 Merkle cap
//!   and sibling digest!) is validated strictly `< BABY_BEAR_P`.
//! - Pre-allocation byte-budget checks before every `Vec::with_capacity`
//!   make length-prefix OOM attacks impossible.
//! - Zero trailing bytes enforced.

use crate::batch_air::WIDTH;
use crate::config::{Challenge, Val};
use crate::inner_config::{InnerChallengeMmcs, InnerStarkProof, InnerValMmcs};
use crate::params::{
    BATCH_FRI_MAX_LOG_ARITY, BATCH_FRI_NUM_QUERIES, MAX_INNER_STARK_PROOF_BYTES,
    NUM_RANDOM_CODEWORDS,
};
use mastercoin_ledger_core::{LedgerError, BABY_BEAR_P};
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::PrunedMerklePaths;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{Commitments, OpenedValues};

/// 4-byte magic prefix for compact canonical v3 Poseidon2-FRI inner proofs.
pub const INNER_PROOF_MAGIC: [u8; 4] = *b"P3I3";

const EXT_DEG: usize = 5;
const HIDING_SALT_LEN: usize = 4;

// Hard structural caps for the untrusted decoder (OOM-DoS fix for
// PRs #824/#825, mirrored from `batch_codec.rs`). A byte-budget
// check alone is vacuous when an inner dimension is zero
// (`count * 0 == 0`), yet the nested loops still allocate one
// `Vec` per outer element. Every wire count is capped against
// the frozen protocol geometry BEFORE any allocation, zero inner
// dimensions are refused whenever an outer count is non-zero,
// and a cumulative allocation budget bounds total elements +
// containers per proof (also bounding `verify_inner_batch_parallel`
// fan-out to cap x bounded-per-proof).
const MAX_CODEC_QUERIES: usize = BATCH_FRI_NUM_QUERIES;
const MAX_CODEC_INPUT_BATCHES: usize = 16;
const MAX_CODEC_MATS: usize = 64;
const MAX_CODEC_MAT_WIDTH: usize = 4096;
const MAX_CODEC_COMMIT_STEPS: usize = 64;
const MAX_CODEC_SIB_PER_Q: usize = 1 << BATCH_FRI_MAX_LOG_ARITY;
const MAX_CODEC_CHUNKS: usize = 64;
const MAX_CODEC_CHUNK_COLS: usize = 16;
const MAX_CODEC_RAND_ROUNDS: usize = 16;
const MAX_CODEC_RAND_PTS: usize = 16;
const MAX_CODEC_RAND_VALS: usize = 1024;
const MAX_CODEC_SIBLING_HASHES: usize = 8192;
const MAX_CODEC_FINAL_POLY: usize = 4096;
const MAX_TOTAL_ALLOCATED_ELEMENTS: usize = 1_048_576;
const POSEIDON_DIGEST_ELEMS: usize = 8;

type InnerCap = MerkleCap<Val, [Val; POSEIDON_DIGEST_ELEMS]>;
type InnerHidingMultiProof = (Vec<Vec<Vec<Val>>>, PrunedMerklePaths<Val, POSEIDON_DIGEST_ELEMS>);

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(65_536),
        }
    }

    fn push_u8(&mut self, v: usize) -> Result<(), LedgerError> {
        let b = u8::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?;
        self.buf.push(b);
        Ok(())
    }

    fn push_u16(&mut self, v: usize) -> Result<(), LedgerError> {
        let x = u16::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?;
        self.buf.extend_from_slice(&x.to_le_bytes());
        Ok(())
    }

    fn push_val(&mut self, x: Val) {
        self.buf.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }

    fn push_digest(&mut self, d: &[Val; POSEIDON_DIGEST_ELEMS]) {
        for v in d {
            self.push_val(*v);
        }
    }

    fn push_challenge(&mut self, x: &Challenge) {
        let coeffs = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(x);
        debug_assert_eq!(coeffs.len(), EXT_DEG);
        for c in coeffs {
            self.push_val(*c);
        }
    }

    fn push_cap(&mut self, cap: &InnerCap) -> Result<(), LedgerError> {
        let roots = cap.roots();
        if roots.len() != 1 {
            return Err(LedgerError::InvalidStarkProof);
        }
        self.push_digest(&roots[0]);
        Ok(())
    }

    fn push_hiding_multiproof(&mut self, mp: &InnerHidingMultiProof) -> Result<(), LedgerError> {
        let (salts, pruned) = mp;
        let num_queries = salts.len();
        self.push_u16(num_queries)?;
        let num_mats = salts.first().map(|q| q.len()).unwrap_or(0);
        self.push_u8(num_mats)?;
        for q_salts in salts {
            if q_salts.len() != num_mats {
                return Err(LedgerError::InvalidStarkProof);
            }
            for m_salts in q_salts {
                if m_salts.len() != HIDING_SALT_LEN {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for s in m_salts {
                    self.push_val(*s);
                }
            }
        }
        self.push_u16(pruned.sibling_hashes.len())?;
        for h in &pruned.sibling_hashes {
            self.push_digest(h);
        }
        Ok(())
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    alloc_budget: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            alloc_budget: MAX_TOTAL_ALLOCATED_ELEMENTS,
        }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn ensure_bytes(&self, count: usize, item_size: usize) -> Result<(), LedgerError> {
        let need = count
            .checked_mul(item_size)
            .ok_or(LedgerError::InvalidStarkProof)?;
        if need > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(())
    }

    fn ensure_capped(count: usize, max: usize) -> Result<(), LedgerError> {
        if count > max {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(())
    }

    fn ensure_rectangular(outer: usize, inner: usize) -> Result<(), LedgerError> {
        if (outer == 0) != (inner == 0) {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(())
    }

    fn charge_alloc(&mut self, elems: usize) -> Result<(), LedgerError> {
        let cost = elems.checked_add(1).ok_or(LedgerError::InvalidStarkProof)?;
        self.alloc_budget = self
            .alloc_budget
            .checked_sub(cost)
            .ok_or(LedgerError::InvalidStarkProof)?;
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if n > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<usize, LedgerError> {
        Ok(usize::from(self.take(1)?[0]))
    }

    fn read_u16(&mut self) -> Result<usize, LedgerError> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_le_bytes([b[0], b[1]])))
    }

    fn read_val(&mut self) -> Result<Val, LedgerError> {
        let b = self.take(4)?;
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if raw >= BABY_BEAR_P {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
        Ok(Val::new(raw))
    }

    fn read_digest(&mut self) -> Result<[Val; POSEIDON_DIGEST_ELEMS], LedgerError> {
        let mut out = [Val::default(); POSEIDON_DIGEST_ELEMS];
        for v in &mut out {
            *v = self.read_val()?;
        }
        Ok(out)
    }

    fn read_cap(&mut self) -> Result<InnerCap, LedgerError> {
        Ok(MerkleCap::new(vec![self.read_digest()?]))
    }

    fn read_challenge(&mut self) -> Result<Challenge, LedgerError> {
        let mut coeffs = [Val::default(); EXT_DEG];
        for c in &mut coeffs {
            *c = self.read_val()?;
        }
        <Challenge as BasedVectorSpace<Val>>::from_basis_coefficients_slice(&coeffs)
            .ok_or(LedgerError::InvalidStarkProof)
    }

    fn read_hiding_multiproof(&mut self) -> Result<InnerHidingMultiProof, LedgerError> {
        let num_queries = self.read_u16()?;
        let num_mats = self.read_u8()?;
        Self::ensure_capped(num_queries, MAX_CODEC_QUERIES)?;
        Self::ensure_capped(num_mats, MAX_CODEC_MATS)?;
        Self::ensure_rectangular(num_queries, num_mats)?;
        let total_salts = num_queries
            .checked_mul(num_mats)
            .and_then(|x| x.checked_mul(HIDING_SALT_LEN))
            .ok_or(LedgerError::InvalidStarkProof)?;
        self.ensure_bytes(total_salts, 4)?;
        self.charge_alloc(
            total_salts.saturating_add(num_queries.saturating_mul(num_mats.saturating_add(1))),
        )?;
        let mut salts = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_salts = Vec::with_capacity(num_mats);
            for _ in 0..num_mats {
                let mut m_salts = Vec::with_capacity(HIDING_SALT_LEN);
                for _ in 0..HIDING_SALT_LEN {
                    m_salts.push(self.read_val()?);
                }
                q_salts.push(m_salts);
            }
            salts.push(q_salts);
        }
        let num_siblings = self.read_u16()?;
        Self::ensure_capped(num_siblings, MAX_CODEC_SIBLING_HASHES)?;
        self.ensure_bytes(num_siblings, POSEIDON_DIGEST_ELEMS * 4)?;
        self.charge_alloc(num_siblings)?;
        let mut sibling_hashes = Vec::with_capacity(num_siblings);
        for _ in 0..num_siblings {
            sibling_hashes.push(self.read_digest()?);
        }
        Ok((salts, PrunedMerklePaths { sibling_hashes }))
    }
}

/// Encode an `InnerStarkProof` into compact canonical `P3I3` bytes.
pub fn encode_inner_proof(proof: &InnerStarkProof) -> Result<Vec<u8>, LedgerError> {
    let mut w = Writer::new();
    w.buf.extend_from_slice(&INNER_PROOF_MAGIC);
    w.push_u8(proof.degree_bits)?;
    w.push_val(proof.ood_pow_witness);

    w.push_cap(&proof.commitments.trace)?;
    w.push_cap(&proof.commitments.quotient_chunks)?;
    let rand_com = proof
        .commitments
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    w.push_cap(rand_com)?;

    if proof.opened_values.trace_local.len() != WIDTH {
        return Err(LedgerError::InvalidStarkProof);
    }
    let trace_next = proof
        .opened_values
        .trace_next
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    if trace_next.len() != WIDTH || proof.opened_values.preprocessed.is_some() {
        return Err(LedgerError::InvalidStarkProof);
    }
    for x in &proof.opened_values.trace_local {
        w.push_challenge(x);
    }
    for x in trace_next {
        w.push_challenge(x);
    }

    let q_chunks = &proof.opened_values.quotient_chunks;
    let num_chunks = q_chunks.len();
    let chunk_cols = q_chunks.first().map(|c| c.len()).unwrap_or(0);
    w.push_u8(num_chunks)?;
    w.push_u8(chunk_cols)?;
    for chunk in q_chunks {
        if chunk.len() != chunk_cols {
            return Err(LedgerError::InvalidStarkProof);
        }
        for x in chunk {
            w.push_challenge(x);
        }
    }

    let rand_evals = proof
        .opened_values
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    if rand_evals.len() != NUM_RANDOM_CODEWORDS {
        return Err(LedgerError::InvalidStarkProof);
    }
    for x in rand_evals {
        w.push_challenge(x);
    }

    let (rand_openings, fri) = &proof.opening_proof;
    w.push_u8(rand_openings.len())?;
    for round in rand_openings {
        w.push_u8(round.len())?;
        for mat in round {
            w.push_u8(mat.len())?;
            for pt in mat {
                w.push_u8(pt.len())?;
                for x in pt {
                    w.push_challenge(x);
                }
            }
        }
    }

    w.push_val(fri.batch_pow_witness);
    w.push_u8(fri.commit_phase_commits.len())?;
    for c in &fri.commit_phase_commits {
        w.push_cap(c)?;
    }
    w.push_u8(fri.commit_pow_witnesses.len())?;
    for pw in &fri.commit_pow_witnesses {
        w.push_val(*pw);
    }

    w.push_u8(fri.input_openings.len())?;
    for batch in &fri.input_openings {
        let num_queries = batch.opened_values.len();
        let num_mats = batch.opened_values.first().map(|q| q.len()).unwrap_or(0);
        w.push_u16(num_queries)?;
        w.push_u8(num_mats)?;
        let mat_widths: Vec<usize> = if let Some(first_q) = batch.opened_values.first() {
            first_q.iter().map(|m| m.len()).collect()
        } else {
            Vec::new()
        };
        for &mw in &mat_widths {
            w.push_u16(mw)?;
        }
        for q_rows in &batch.opened_values {
            if q_rows.len() != num_mats {
                return Err(LedgerError::InvalidStarkProof);
            }
            for (m_idx, row) in q_rows.iter().enumerate() {
                if row.len() != mat_widths[m_idx] {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for val in row {
                    w.push_val(*val);
                }
            }
        }
        w.push_hiding_multiproof(&batch.opening_proof)?;
    }

    w.push_u8(fri.commit_phase_openings.len())?;
    for step in &fri.commit_phase_openings {
        let num_queries = step.sibling_values.len();
        let sib_per_q = step.sibling_values.first().map(|q| q.len()).unwrap_or(0);
        w.push_u16(num_queries)?;
        w.push_u8(sib_per_q)?;
        for q_sibs in &step.sibling_values {
            if q_sibs.len() != sib_per_q {
                return Err(LedgerError::InvalidStarkProof);
            }
            for x in q_sibs {
                w.push_challenge(x);
            }
        }
        w.push_hiding_multiproof(&step.opening_proof)?;
    }

    w.push_u16(fri.final_poly.len())?;
    for x in &fri.final_poly {
        w.push_challenge(x);
    }
    w.push_val(fri.query_pow_witness);

    if w.buf.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(w.buf)
}

/// Decode a compact canonical `P3I3` inner proof, failing closed on
/// oversize, bad magic, non-canonical BabyBear limbs, truncation, or
/// trailing bytes.
pub fn decode_inner_proof(bytes: &[u8]) -> Result<InnerStarkProof, LedgerError> {
    if bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let mut r = Reader::new(bytes);
    if r.take(4)? != INNER_PROOF_MAGIC {
        return Err(LedgerError::InvalidStarkProof);
    }
    let degree_bits = r.read_u8()?;
    let ood_pow_witness = r.read_val()?;

    let commitments = Commitments {
        trace: r.read_cap()?,
        quotient_chunks: r.read_cap()?,
        random: Some(r.read_cap()?),
    };

    r.ensure_bytes(WIDTH * 2, EXT_DEG * 4)?;
    let mut trace_local = Vec::with_capacity(WIDTH);
    for _ in 0..WIDTH {
        trace_local.push(r.read_challenge()?);
    }
    let mut trace_next = Vec::with_capacity(WIDTH);
    for _ in 0..WIDTH {
        trace_next.push(r.read_challenge()?);
    }

    let num_chunks = r.read_u8()?;
    let chunk_cols = r.read_u8()?;
    Reader::ensure_capped(num_chunks, MAX_CODEC_CHUNKS)?;
    Reader::ensure_capped(chunk_cols, MAX_CODEC_CHUNK_COLS)?;
    Reader::ensure_rectangular(num_chunks, chunk_cols)?;
    let total_q = num_chunks
        .checked_mul(chunk_cols)
        .ok_or(LedgerError::InvalidStarkProof)?;
    r.ensure_bytes(total_q, EXT_DEG * 4)?;
    r.charge_alloc(total_q.saturating_add(num_chunks))?;
    let mut quotient_chunks = Vec::with_capacity(num_chunks);
    for _ in 0..num_chunks {
        let mut chunk = Vec::with_capacity(chunk_cols);
        for _ in 0..chunk_cols {
            chunk.push(r.read_challenge()?);
        }
        quotient_chunks.push(chunk);
    }

    r.ensure_bytes(NUM_RANDOM_CODEWORDS, EXT_DEG * 4)?;
    let mut random_evals = Vec::with_capacity(NUM_RANDOM_CODEWORDS);
    for _ in 0..NUM_RANDOM_CODEWORDS {
        random_evals.push(r.read_challenge()?);
    }

    let opened_values = OpenedValues {
        trace_local,
        trace_next: Some(trace_next),
        preprocessed: None,
        quotient_chunks,
        random: Some(random_evals),
    };

    let num_rand_rounds = r.read_u8()?;
    Reader::ensure_capped(num_rand_rounds, MAX_CODEC_RAND_ROUNDS)?;
    r.ensure_bytes(num_rand_rounds, 1)?;
    r.charge_alloc(num_rand_rounds)?;
    let mut rand_openings = Vec::with_capacity(num_rand_rounds);
    for _ in 0..num_rand_rounds {
        let num_mats = r.read_u8()?;
        Reader::ensure_capped(num_mats, MAX_CODEC_MATS)?;
        r.ensure_bytes(num_mats, 1)?;
        r.charge_alloc(num_mats)?;
        let mut round = Vec::with_capacity(num_mats);
        for _ in 0..num_mats {
            let num_pts = r.read_u8()?;
            Reader::ensure_capped(num_pts, MAX_CODEC_RAND_PTS)?;
            r.ensure_bytes(num_pts, 1)?;
            r.charge_alloc(num_pts)?;
            let mut mat = Vec::with_capacity(num_pts);
            for _ in 0..num_pts {
                let num_vals = r.read_u8()?;
                Reader::ensure_capped(num_vals, MAX_CODEC_RAND_VALS)?;
                r.ensure_bytes(num_vals, EXT_DEG * 4)?;
                r.charge_alloc(num_vals)?;
                let mut pt = Vec::with_capacity(num_vals);
                for _ in 0..num_vals {
                    pt.push(r.read_challenge()?);
                }
                mat.push(pt);
            }
            round.push(mat);
        }
        rand_openings.push(round);
    }

    let batch_pow_witness = r.read_val()?;
    let num_commits = r.read_u8()?;
    Reader::ensure_capped(num_commits, MAX_CODEC_COMMIT_STEPS)?;
    r.ensure_bytes(num_commits, POSEIDON_DIGEST_ELEMS * 4)?;
    r.charge_alloc(num_commits)?;
    let mut commit_phase_commits = Vec::with_capacity(num_commits);
    for _ in 0..num_commits {
        commit_phase_commits.push(r.read_cap()?);
    }
    let num_pows = r.read_u8()?;
    Reader::ensure_capped(num_pows, MAX_CODEC_COMMIT_STEPS)?;
    r.ensure_bytes(num_pows, 4)?;
    r.charge_alloc(num_pows)?;
    let mut commit_pow_witnesses = Vec::with_capacity(num_pows);
    for _ in 0..num_pows {
        commit_pow_witnesses.push(r.read_val()?);
    }

    let num_input_batches = r.read_u8()?;
    Reader::ensure_capped(num_input_batches, MAX_CODEC_INPUT_BATCHES)?;
    r.ensure_bytes(num_input_batches, 3)?;
    r.charge_alloc(num_input_batches)?;
    let mut input_openings: Vec<BatchMultiOpening<Val, InnerValMmcs>> =
        Vec::with_capacity(num_input_batches);
    for _ in 0..num_input_batches {
        let num_queries = r.read_u16()?;
        let num_mats = r.read_u8()?;
        Reader::ensure_capped(num_queries, MAX_CODEC_QUERIES)?;
        Reader::ensure_capped(num_mats, MAX_CODEC_MATS)?;
        Reader::ensure_rectangular(num_queries, num_mats)?;
        r.ensure_bytes(num_mats, 2)?;
        let mut mat_widths = Vec::with_capacity(num_mats);
        let mut row_vals_sum: usize = 0;
        for _ in 0..num_mats {
            let mw = r.read_u16()?;
            if mw == 0 || mw > MAX_CODEC_MAT_WIDTH {
                return Err(LedgerError::InvalidStarkProof);
            }
            row_vals_sum = row_vals_sum
                .checked_add(mw)
                .ok_or(LedgerError::InvalidStarkProof)?;
            mat_widths.push(mw);
        }
        let total_vals = num_queries
            .checked_mul(row_vals_sum)
            .ok_or(LedgerError::InvalidStarkProof)?;
        r.ensure_bytes(total_vals, 4)?;
        r.charge_alloc(
            total_vals.saturating_add(num_queries.saturating_mul(num_mats.saturating_add(1))),
        )?;
        let mut opened = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_rows = Vec::with_capacity(num_mats);
            for &mw in &mat_widths {
                let mut row = Vec::with_capacity(mw);
                for _ in 0..mw {
                    row.push(r.read_val()?);
                }
                q_rows.push(row);
            }
            opened.push(q_rows);
        }
        let opening_proof = r.read_hiding_multiproof()?;
        input_openings.push(BatchMultiOpening {
            opened_values: opened,
            opening_proof,
        });
    }

    let num_commit_steps = r.read_u8()?;
    Reader::ensure_capped(num_commit_steps, MAX_CODEC_COMMIT_STEPS)?;
    r.ensure_bytes(num_commit_steps, 3)?;
    r.charge_alloc(num_commit_steps)?;
    let mut commit_phase_openings: Vec<CommitPhaseMultiStep<Challenge, InnerChallengeMmcs>> =
        Vec::with_capacity(num_commit_steps);
    for _ in 0..num_commit_steps {
        let num_queries = r.read_u16()?;
        let sib_per_q = r.read_u8()?;
        Reader::ensure_capped(num_queries, MAX_CODEC_QUERIES)?;
        Reader::ensure_capped(sib_per_q, MAX_CODEC_SIB_PER_Q)?;
        Reader::ensure_rectangular(num_queries, sib_per_q)?;
        let total_sibs = num_queries
            .checked_mul(sib_per_q)
            .ok_or(LedgerError::InvalidStarkProof)?;
        r.ensure_bytes(total_sibs, EXT_DEG * 4)?;
        r.charge_alloc(total_sibs.saturating_add(num_queries))?;
        let mut sibling_values = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_sibs = Vec::with_capacity(sib_per_q);
            for _ in 0..sib_per_q {
                q_sibs.push(r.read_challenge()?);
            }
            sibling_values.push(q_sibs);
        }
        let opening_proof = r.read_hiding_multiproof()?;
        commit_phase_openings.push(CommitPhaseMultiStep {
            sibling_values,
            opening_proof,
        });
    }

    let final_poly_len = r.read_u16()?;
    Reader::ensure_capped(final_poly_len, MAX_CODEC_FINAL_POLY)?;
    r.ensure_bytes(final_poly_len, EXT_DEG * 4)?;
    r.charge_alloc(final_poly_len)?;
    let mut final_poly = Vec::with_capacity(final_poly_len);
    for _ in 0..final_poly_len {
        final_poly.push(r.read_challenge()?);
    }
    let query_pow_witness = r.read_val()?;

    if r.remaining() != 0 {
        return Err(LedgerError::InvalidStarkProof);
    }

    let fri_proof = FriProof {
        batch_pow_witness,
        commit_phase_commits,
        commit_pow_witnesses,
        input_openings,
        commit_phase_openings,
        final_poly,
        query_pow_witness,
    };

    Ok(InnerStarkProof {
        commitments,
        opened_values,
        opening_proof: (rand_openings, fri_proof),
        degree_bits,
        ood_pow_witness,
    })
}

/// Read the claimed `degree_bits` from a `P3I3` inner proof (`None` if malformed).
pub fn parse_inner_proof_degree_bits(bytes: &[u8]) -> Option<usize> {
    Some(decode_inner_proof(bytes).ok()?.degree_bits)
}

/// Replace `degree_bits` in a serialized `P3I3` proof (for height-pin attack tests).
pub fn with_inner_proof_degree_bits(bytes: &[u8], degree_bits: usize) -> Option<Vec<u8>> {
    let mut proof = decode_inner_proof(bytes).ok()?;
    proof.degree_bits = degree_bits;
    encode_inner_proof(&proof).ok()
}
