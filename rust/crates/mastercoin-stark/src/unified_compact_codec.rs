//! Phase 2B-6 compact claim compression (`P3U4`): the `P3U3`
//! claim set of Phase 2B-5 (`RecursiveAggregateInnerClaim`,
//! 44,293 B per real `P3I3` user at `N = 2`) is replaced on the
//! wire by a compact seed from which the verifier
//! deterministically reconstructs the EXACT full claim, then
//! runs the EXACT SAME `verify_inner_cross_binding` checks and
//! single `UnifiedRecursiveAir` outer STARK verification as
//! `P3U3`. The payload is bound under
//! `SHA256("MCL1-STARK-v3-AGG-UNIFIED-V4" || ...)`
//! ([`crate::unified_recursive_air::compute_unified_binding_digest_v4`])
//! with magic `P3U4`, strictly domain-separated from `P3U3`.
//!
//! # Measured `P3U3` audit (one real `P3I3` user, `N = 2`)
//!
//! | component | `P3U3` bytes | why it is redundant |
//! |---|---|---|
//! | `sponge.steps` (148 steps) | 10,004 | the whole `DuplexChallenger` transcript is a deterministic replay of the inner transcript phases over `(caps, public inputs, opened values, PoW witnesses, FRI caps, final poly)` |
//! | `ood.constraints` (448 `F_{p^5}`) | 8,960 of 9,328 | each residual is `BatchTransferAir::eval` at `zeta` over `(trace_local, trace_next, periodic(zeta), public inputs)`; `z_h` / `quotient_zps` are domain functions of `zeta`, quotient chunks are a basis recomposition of the opened chunks |
//! | `fri.fold_openings` (26 queries x 4 rounds) | 22,360 of ~23k | per-round `beta` duplicates `fri_betas`, `points` / `position` are domain functions of `(query_index, round)`, one eval per round duplicates the incoming folded value, `folded` is the tree fold of the rest, every `final_value` duplicates `final_poly[0]` |
//! | `merkle_openings` (3 openings, depth 15) | 1,689 | each `root` duplicates a commitment cap (recomputed by folding), `is_right` flags pack into one `u32` |
//!
//! # What the compact seed keeps
//!
//! Only values no verifier-side computation can produce: the
//! commitment caps, the inner proof's opened values at `zeta`
//! (`trace_local` / `trace_next` / quotient / random, plus the
//! hiding random-codeword openings), the four PoW witnesses,
//! the FRI final polynomial, each query's initial reduced
//! opening and sibling evaluations, and each Merkle leaf with
//! its sibling digests. Everything else (`sponge` steps,
//! `alpha` / `zeta` / `pcs_alpha` / `fri_betas` / query
//! indices, OOD constraints / `z_h` / `quotient_zps`, FRI
//! points / positions / folded values, Merkle roots) is
//! recomputed on decode and cross-checked by the unchanged
//! Phase 2B-4/2B-5 verifiers, so a tampered seed fails closed
//! exactly where the equivalent `P3U3` tamper would.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::air::W;
use crate::batch_air::{BatchTransferAir, WIDTH as INNER_AIR_WIDTH};
use crate::config::{batch_prover_config, batch_verifier_config, Challenge, Val};
use crate::digest::StarkDigest;
use crate::ext5_air::challenge_to_basis;
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{
    inner_verifier_config, InnerChallengeMmcs, InnerChallenger, InnerFieldHash, InnerPcs,
    InnerValMmcs,
};
use crate::inner_stark::build_inner_public_inputs;
use crate::inner_transcript::RecursiveInnerWitness;
use crate::params::{
    private_transfers_activated, BATCH_FRI_LOG_BLOWUP, BATCH_FRI_LOG_FINAL_POLY_LEN,
    BATCH_FRI_MAX_LOG_ARITY, BATCH_FRI_NUM_QUERIES, BATCH_FRI_QUERY_POW_BITS,
    EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES, NUM_RANDOM_CODEWORDS,
    ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2::Poseidon2State;
use crate::poseidon2_merkle_air::{fold_truncated_merkle_path, Poseidon2MerkleOpening};
use crate::public_inputs::validate_statement_shape;
use crate::recursive_aggregator::{extract_real_inner_merkle_openings, RecursiveAggregateInnerClaim};
use crate::recursive_fri_air::{
    extract_real_inner_fri_fold_chains, tree_fold_native, FriFoldExtraction, FriFoldOpening,
    FriFoldRound, FriQuotientOpening, FriQuotientStep,
};
use crate::recursive_ood_air::{extract_inner_ood_claim, RecursiveOodClaim};
use crate::recursive_sponge_air::{
    record_inner_proof_sponge_transcript, DuplexSpongeStep, DuplexSpongeTranscript, SPONGE_RATE,
};
use crate::unified_recursive_air::{
    build_unified_public_inputs, build_unified_trace, compute_unified_binding_digest_v4,
    decode_unified_outer_proof, encode_unified_outer_proof, unified_expected_degree_bits,
    unified_log_num_quotient_chunks, unified_num_quotient_chunks, unified_trace_height,
    verify_inner_cross_binding, UnifiedRecursiveAir, MAX_UNIFIED_BATCH, MAX_UNIFIED_PROOF_BYTES,
};
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, BABY_BEAR_P, EMPTY_LEAF,
    MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_air::symbolic::AirLayout;
use p3_air::{Air, AirBuilder, BaseAir, RowWindow};
use p3_baby_bear::{default_babybear_poseidon2_24, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::{CommitmentOpening, Pcs, PolynomialSpace};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{
    ExtensionField, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField,
};
use p3_fri::{
    fold_schedule, FriParameters, FriShape, PcsShape, PcsVerifierTranscript,
    VerifierTranscript as FriVerifierTranscript,
};
use p3_symmetric::{CryptographicPermutation, MerkleCap, Permutation};
use p3_uni_stark::{get_log_num_quotient_chunks_for_domain, StarkGenericConfig, StarkShape, StarkVerifierTranscript};
use rand::rngs::StdRng;
use rand::SeedableRng;

/// 4-byte magic prefix for compact `P3U4` unified proofs.
pub const P3U4_MAGIC: [u8; 4] = *b"P3U4";
/// Alias matching the magic bytes.
pub const COMPACT_PROOF_MAGIC: [u8; 4] = P3U4_MAGIC;
/// Codec version byte stored after [`P3U4_MAGIC`].
pub const P3U4_VERSION: u8 = 1;
/// Alias for [`P3U4_VERSION`].
pub const COMPACT_PROOF_VERSION: u8 = P3U4_VERSION;
/// Maximum independent inner proofs in one compact batch.
pub const MAX_COMPACT_BATCH: usize = MAX_UNIFIED_BATCH;
/// Maximum serialized `P3U4` byte length.
pub const MAX_COMPACT_PROOF_BYTES: usize = MAX_UNIFIED_PROOF_BYTES;

const EXT_DEG: usize = 5;
const INNER_NUM_QUOTIENT_CHUNKS: usize = 8;
const INNER_CHUNK_COLS: usize = 5;
const MAX_FRI_COMMIT_CAPS_PER_INNER: usize = 16;
const MAX_FOLD_CHAINS_PER_INNER: usize = 256;
const MAX_FOLD_ROUNDS_PER_CHAIN: usize = 16;
const MAX_MERKLE_OPENINGS_PER_INNER: usize = 8;
const MAX_MERKLE_DEPTH: usize = 32;

/// Exact per-component `P3U3` wire sizes of one
/// [`RecursiveAggregateInnerClaim`], as written by
/// `encode_unified_recursive_proof` (Phase 2B-6 audit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerClaimByteBreakdown {
    pub sponge_bytes: usize,
    pub ood_bytes: usize,
    pub fri_bytes: usize,
    pub merkle_bytes: usize,
    pub total_bytes: usize,
}

/// Audit the exact `P3U3` serialized size of every
/// sub-component of one inner claim.
pub fn p3u3_inner_claim_breakdown(
    inner: &RecursiveAggregateInnerClaim,
) -> InnerClaimByteBreakdown {
    let sponge_bytes = 4
        + inner
            .sponge
            .steps
            .iter()
            .map(|s| {
                1 + SPONGE_RATE * 4
                    + 1
                    + if s.check_output_rate.is_some() {
                        SPONGE_RATE * 4
                    } else {
                        0
                    }
            })
            .sum::<usize>()
        + EXT_DEG * 4 * 2;
    let ood_bytes = EXT_DEG * 4 * 2
        + 4
        + inner.ood.quotient_zps.len() * EXT_DEG * 4
        + inner.ood.quotient_chunks.len() * EXT_DEG * 4
        + 4
        + inner.ood.constraints.len() * EXT_DEG * 4;
    let wit = &inner.fri.witness;
    let mut fri_bytes = 1 + 32 * 3 + 4 + wit.fri_commit_caps.len() * 32 + EXT_DEG * 4 * 3 + 4;
    fri_bytes += EXT_DEG * 4;
    fri_bytes += 4 + inner.fri.fri_betas.len() * EXT_DEG * 4;
    fri_bytes += 4 + inner.fri.query_indices.len() * 4;
    fri_bytes += 4 + inner.fri.log_arities.len();
    fri_bytes += 4;
    for op in &inner.fri.fold_openings {
        fri_bytes += EXT_DEG * 4 + 4;
        for round in &op.rounds {
            fri_bytes += 4 + round.evals.len() * EXT_DEG * 4 + EXT_DEG * 4
                + round.points.len() * 4 + 4 + EXT_DEG * 4;
        }
        fri_bytes += EXT_DEG * 4;
    }
    fri_bytes += 4 + inner.fri.quotient_opening.steps.len() * EXT_DEG * 4 * 2 + EXT_DEG * 4;
    fri_bytes += 4 + inner.fri.final_poly.len() * EXT_DEG * 4;
    let merkle_bytes = 4
        + inner
            .merkle_openings
            .iter()
            .map(|op| 32 + 32 + 4 + op.steps.len() * 33)
            .sum::<usize>();
    InnerClaimByteBreakdown {
        sponge_bytes,
        ood_bytes,
        fri_bytes,
        merkle_bytes,
        total_bytes: sponge_bytes + ood_bytes + fri_bytes + merkle_bytes,
    }
}

/// One compact Merkle opening: leaf plus sibling digests;
/// `is_right[i]` says the running digest is the right child
/// at level `i` (packed into one `u32` on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactMerkleOpening {
    pub leaf: [Val; 8],
    pub sibling_digests: Vec<[Val; 8]>,
    pub is_right: Vec<bool>,
}

/// Compact seed for one inner `P3I3` proof: exactly the
/// values the `P3U4` verifier cannot recompute. See the
/// module docs for what is derived from this seed instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactInnerSeed {
    pub trace_cap: [Val; 8],
    pub quotient_cap: [Val; 8],
    pub random_cap: [Val; 8],
    pub fri_commit_caps: Vec<[Val; 8]>,
    /// Inner trace evaluated at `zeta` (148 challenges).
    pub trace_local: Vec<Challenge>,
    /// Inner trace evaluated at `g * zeta` (148 challenges).
    pub trace_next: Vec<Challenge>,
    /// Opened quotient chunks (8 chunks x 5 challenges).
    pub quotient_opened: Vec<Vec<Challenge>>,
    /// Masking polynomial evaluated at `zeta` (5 challenges).
    pub random_opened: Vec<Challenge>,
    /// Hiding random-codeword openings, nested
    /// `[round][matrix][point][value]` with the exact shape
    /// of a real `P3I3` proof (3 rounds, 55 challenges).
    pub rand_openings: Vec<Vec<Vec<Vec<Challenge>>>>,
    pub ood_pow_witness: Val,
    pub batch_pow_witness: Val,
    pub commit_pow_witnesses: Vec<Val>,
    pub query_pow_witness: Val,
    /// Inner FRI final polynomial (exactly 1 challenge).
    pub final_poly: Vec<Challenge>,
    /// Per-query initial reduced opening (26 challenges).
    pub fold_initials: Vec<Challenge>,
    /// Per-query, per-round sibling evaluations in slot
    /// order skipping the incoming folded value's slot:
    /// `[query][round][arity - 1]` challenges.
    pub fold_siblings: Vec<Vec<Vec<Challenge>>>,
    pub merkle_openings: Vec<CompactMerkleOpening>,
}

/// One compact unified proof: the `P3U4` binding digest,
/// one compact seed per inner proof, and the SAME single
/// outer SHA-256-FRI proof bytes a `P3U3` proof carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedCompactProof {
    pub network: LedgerNetwork,
    pub binding_digest: [u8; 32],
    pub inners: Vec<CompactInnerSeed>,
    pub outer_proof: Vec<u8>,
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn push_u32(&mut self, v: usize) -> Result<(), LedgerError> {
        let x = u32::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?;
        self.buf.extend_from_slice(&x.to_le_bytes());
        Ok(())
    }
    fn push_val(&mut self, x: Val) {
        self.buf.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    fn push_digest(&mut self, d: &[Val; 8]) {
        for v in d {
            self.push_val(*v);
        }
    }
    fn push_challenge(&mut self, x: &Challenge) {
        for c in challenge_to_basis(x) {
            self.push_val(c);
        }
    }
    fn push_bytes(&mut self, b: &[u8]) -> Result<(), LedgerError> {
        self.push_u32(b.len())?;
        self.buf.extend_from_slice(b);
        Ok(())
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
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
    fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if n > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }
    fn read_u32_raw(&mut self) -> Result<u32, LedgerError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_u32(&mut self) -> Result<usize, LedgerError> {
        Ok(self.read_u32_raw()? as usize)
    }
    fn read_val(&mut self) -> Result<Val, LedgerError> {
        let b = self.take(4)?;
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if raw >= BABY_BEAR_P {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
        Ok(Val::new(raw))
    }
    fn read_digest(&mut self) -> Result<[Val; 8], LedgerError> {
        let mut out = [Val::default(); 8];
        for v in &mut out {
            *v = self.read_val()?;
        }
        Ok(out)
    }
    fn read_challenge(&mut self) -> Result<Challenge, LedgerError> {
        let mut coeffs = [Val::default(); EXT_DEG];
        for c in &mut coeffs {
            *c = self.read_val()?;
        }
        Ok(crate::ext5_air::basis_to_challenge(coeffs))
    }
    fn read_len(&mut self, max: usize, item_size: usize) -> Result<usize, LedgerError> {
        let n = self.read_u32()?;
        if n > max {
            return Err(LedgerError::InvalidStarkProof);
        }
        self.ensure_bytes(n, item_size)?;
        Ok(n)
    }
    fn read_bytes(&mut self, max: usize) -> Result<Vec<u8>, LedgerError> {
        let n = self.read_u32()?;
        if n == 0 || n > max {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(self.take(n)?.to_vec())
    }
}

fn validate_seed_shapes(seed: &CompactInnerSeed) -> Result<(), LedgerError> {
    if seed.fri_commit_caps.len() > MAX_FRI_COMMIT_CAPS_PER_INNER
        || seed.trace_local.len() != INNER_AIR_WIDTH
        || seed.trace_next.len() != INNER_AIR_WIDTH
        || seed.quotient_opened.len() != INNER_NUM_QUOTIENT_CHUNKS
        || seed
            .quotient_opened
            .iter()
            .any(|c| c.len() != INNER_CHUNK_COLS)
        || seed.random_opened.len() != NUM_RANDOM_CODEWORDS
        || seed.commit_pow_witnesses.len() > MAX_FOLD_ROUNDS_PER_CHAIN
        || seed.final_poly.is_empty()
        || seed.final_poly.len() > MAX_FOLD_ROUNDS_PER_CHAIN
        || seed.fold_initials.is_empty()
        || seed.fold_initials.len() > MAX_FOLD_CHAINS_PER_INNER
        || seed.fold_siblings.len() != seed.fold_initials.len()
        || seed.merkle_openings.is_empty()
        || seed.merkle_openings.len() > MAX_MERKLE_OPENINGS_PER_INNER
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    // Exact hiding-opening shape of a real `P3I3` proof:
    // round 0: 1 matrix x 1 point, round 1: 1 matrix x 2
    // points, round 2: 8 matrices x 1 point, 5 values each.
    let ro = &seed.rand_openings;
    if ro.len() != 3
        || ro[0].len() != 1
        || ro[0][0].len() != 1
        || ro[1].len() != 1
        || ro[1][0].len() != 2
        || ro[2].len() != INNER_NUM_QUOTIENT_CHUNKS
        || ro[2].iter().any(|m| m.len() != 1)
        || ro.iter().any(|round| {
            round.iter().any(|mat| {
                mat.iter()
                    .any(|pt| pt.len() != NUM_RANDOM_CODEWORDS)
            })
        })
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    for rounds in &seed.fold_siblings {
        if rounds.is_empty() || rounds.len() > MAX_FOLD_ROUNDS_PER_CHAIN {
            return Err(LedgerError::InvalidStarkProof);
        }
        for sibs in rounds {
            if sibs.len() + 1 != 2 && sibs.len() + 1 != 8 {
                return Err(LedgerError::InvalidStarkProof);
            }
        }
    }
    for op in &seed.merkle_openings {
        if op.sibling_digests.is_empty()
            || op.sibling_digests.len() > MAX_MERKLE_DEPTH
            || op.is_right.len() != op.sibling_digests.len()
        {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    Ok(())
}

/// Encode a [`UnifiedCompactProof`] into canonical `P3U4`
/// bytes, failing closed on any malformed seed shape.
pub fn encode_unified_compact_proof(
    proof: &UnifiedCompactProof,
) -> Result<Vec<u8>, LedgerError> {
    if proof.inners.is_empty() || proof.inners.len() > MAX_COMPACT_BATCH {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof.outer_proof.is_empty()
        || proof.outer_proof.len() > MAX_STARK_BATCH_PROOF_BYTES
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    for seed in &proof.inners {
        validate_seed_shapes(seed)?;
    }
    let mut w = Writer {
        buf: Vec::with_capacity(65_536),
    };
    w.buf.extend_from_slice(&P3U4_MAGIC);
    w.push_u8(P3U4_VERSION);
    w.push_u8(proof.network.tag_byte());
    w.buf.extend_from_slice(&proof.binding_digest);
    w.push_u32(proof.inners.len())?;
    for seed in &proof.inners {
        w.push_digest(&seed.trace_cap);
        w.push_digest(&seed.quotient_cap);
        w.push_digest(&seed.random_cap);
        w.push_u32(seed.fri_commit_caps.len())?;
        for cap in &seed.fri_commit_caps {
            w.push_digest(cap);
        }
        for x in &seed.trace_local {
            w.push_challenge(x);
        }
        for x in &seed.trace_next {
            w.push_challenge(x);
        }
        for chunk in &seed.quotient_opened {
            for x in chunk {
                w.push_challenge(x);
            }
        }
        for x in &seed.random_opened {
            w.push_challenge(x);
        }
        // Fixed hiding-opening order: r0p0, r1p0, r1p1, then
        // the 8 quotient matrices of round 2.
        for x in &seed.rand_openings[0][0][0] {
            w.push_challenge(x);
        }
        for pt in &seed.rand_openings[1][0] {
            for x in pt {
                w.push_challenge(x);
            }
        }
        for mat in &seed.rand_openings[2] {
            for x in &mat[0] {
                w.push_challenge(x);
            }
        }
        w.push_val(seed.ood_pow_witness);
        w.push_val(seed.batch_pow_witness);
        w.push_u32(seed.commit_pow_witnesses.len())?;
        for pw in &seed.commit_pow_witnesses {
            w.push_val(*pw);
        }
        w.push_val(seed.query_pow_witness);
        w.push_u32(seed.final_poly.len())?;
        for x in &seed.final_poly {
            w.push_challenge(x);
        }
        w.push_u32(seed.fold_initials.len())?;
        for x in &seed.fold_initials {
            w.push_challenge(x);
        }
        for rounds in &seed.fold_siblings {
            w.push_u32(rounds.len())?;
            for sibs in rounds {
                w.push_u32(sibs.len())?;
                for x in sibs {
                    w.push_challenge(x);
                }
            }
        }
        w.push_u32(seed.merkle_openings.len())?;
        for op in &seed.merkle_openings {
            w.push_digest(&op.leaf);
            w.push_u32(op.sibling_digests.len())?;
            let mut bits: u32 = 0;
            for (i, &is_right) in op.is_right.iter().enumerate() {
                if is_right {
                    bits |= 1u32 << i;
                }
            }
            w.buf.extend_from_slice(&bits.to_le_bytes());
            for sib in &op.sibling_digests {
                w.push_digest(sib);
            }
        }
    }
    w.push_bytes(&proof.outer_proof)?;
    if w.buf.len() > MAX_COMPACT_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(w.buf)
}

/// Decode canonical `P3U4` bytes, failing closed on
/// oversize, bad magic or version, non-canonical BabyBear
/// limbs, out-of-bound lengths, truncation, or trailing
/// bytes. Every length-prefixed section is budget-checked
/// against the remaining bytes before any allocation.
pub fn decode_unified_compact_proof(
    bytes: &[u8],
) -> Result<UnifiedCompactProof, LedgerError> {
    if bytes.len() > MAX_COMPACT_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let mut r = Reader { data: bytes, pos: 0 };
    if r.take(4)? != P3U4_MAGIC {
        return Err(LedgerError::InvalidStarkProof);
    }
    if r.read_u8()? != P3U4_VERSION {
        return Err(LedgerError::InvalidStarkProof);
    }
    let network = LedgerNetwork::from_tag_byte(r.read_u8()?)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let mut binding_digest = [0u8; 32];
    binding_digest.copy_from_slice(r.take(32)?);
    let n_inners = r.read_len(MAX_COMPACT_BATCH, 64)?;
    if n_inners == 0 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut inners = Vec::with_capacity(n_inners);
    for _ in 0..n_inners {
        let trace_cap = r.read_digest()?;
        let quotient_cap = r.read_digest()?;
        let random_cap = r.read_digest()?;
        let n_caps = r.read_len(MAX_FRI_COMMIT_CAPS_PER_INNER, 32)?;
        let mut fri_commit_caps = Vec::with_capacity(n_caps);
        for _ in 0..n_caps {
            fri_commit_caps.push(r.read_digest()?);
        }
        r.ensure_bytes(INNER_AIR_WIDTH * 2, EXT_DEG * 4)?;
        let mut trace_local = Vec::with_capacity(INNER_AIR_WIDTH);
        for _ in 0..INNER_AIR_WIDTH {
            trace_local.push(r.read_challenge()?);
        }
        let mut trace_next = Vec::with_capacity(INNER_AIR_WIDTH);
        for _ in 0..INNER_AIR_WIDTH {
            trace_next.push(r.read_challenge()?);
        }
        r.ensure_bytes(
            INNER_NUM_QUOTIENT_CHUNKS * INNER_CHUNK_COLS,
            EXT_DEG * 4,
        )?;
        let mut quotient_opened = Vec::with_capacity(INNER_NUM_QUOTIENT_CHUNKS);
        for _ in 0..INNER_NUM_QUOTIENT_CHUNKS {
            let mut chunk = Vec::with_capacity(INNER_CHUNK_COLS);
            for _ in 0..INNER_CHUNK_COLS {
                chunk.push(r.read_challenge()?);
            }
            quotient_opened.push(chunk);
        }
        let mut random_opened = Vec::with_capacity(NUM_RANDOM_CODEWORDS);
        for _ in 0..NUM_RANDOM_CODEWORDS {
            random_opened.push(r.read_challenge()?);
        }
        // 55 hiding-opening challenges in fixed order.
        r.ensure_bytes(55, EXT_DEG * 4)?;
        let mut flat_rand = Vec::with_capacity(55);
        for _ in 0..55 {
            flat_rand.push(r.read_challenge()?);
        }
        let mut fr = flat_rand.into_iter();
        let next5 = |fr: &mut std::vec::IntoIter<Challenge>| -> Vec<Challenge> {
            (0..NUM_RANDOM_CODEWORDS)
                .map(|_| fr.next().expect("budget-checked"))
                .collect()
        };
        let rand_openings = vec![
            vec![vec![next5(&mut fr)]],
            vec![vec![next5(&mut fr), next5(&mut fr)]],
            (0..INNER_NUM_QUOTIENT_CHUNKS)
                .map(|_| vec![next5(&mut fr)])
                .collect::<Vec<_>>(),
        ];
        let ood_pow_witness = r.read_val()?;
        let batch_pow_witness = r.read_val()?;
        let n_pows = r.read_len(MAX_FOLD_ROUNDS_PER_CHAIN, 4)?;
        let mut commit_pow_witnesses = Vec::with_capacity(n_pows);
        for _ in 0..n_pows {
            commit_pow_witnesses.push(r.read_val()?);
        }
        let query_pow_witness = r.read_val()?;
        let n_final = r.read_len(MAX_FOLD_ROUNDS_PER_CHAIN, EXT_DEG * 4)?;
        if n_final == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut final_poly = Vec::with_capacity(n_final);
        for _ in 0..n_final {
            final_poly.push(r.read_challenge()?);
        }
        let n_queries = r.read_len(MAX_FOLD_CHAINS_PER_INNER, EXT_DEG * 4)?;
        if n_queries == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut fold_initials = Vec::with_capacity(n_queries);
        for _ in 0..n_queries {
            fold_initials.push(r.read_challenge()?);
        }
        let mut fold_siblings = Vec::with_capacity(n_queries);
        for _ in 0..n_queries {
            let n_rounds = r.read_len(MAX_FOLD_ROUNDS_PER_CHAIN, 8)?;
            if n_rounds == 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut rounds = Vec::with_capacity(n_rounds);
            for _ in 0..n_rounds {
                let n_sibs = r.read_u32()?;
                if n_sibs + 1 != 2 && n_sibs + 1 != 8 {
                    return Err(LedgerError::InvalidStarkProof);
                }
                r.ensure_bytes(n_sibs, EXT_DEG * 4)?;
                let mut sibs = Vec::with_capacity(n_sibs);
                for _ in 0..n_sibs {
                    sibs.push(r.read_challenge()?);
                }
                rounds.push(sibs);
            }
            fold_siblings.push(rounds);
        }
        let n_merk = r.read_len(MAX_MERKLE_OPENINGS_PER_INNER, 65)?;
        if n_merk == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut merkle_openings = Vec::with_capacity(n_merk);
        for _ in 0..n_merk {
            let leaf = r.read_digest()?;
            let depth = r.read_len(MAX_MERKLE_DEPTH, 32)?;
            if depth == 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let bits = r.read_u32_raw()?;
            if depth < 32 && (bits >> depth) != 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut sibling_digests = Vec::with_capacity(depth);
            for _ in 0..depth {
                sibling_digests.push(r.read_digest()?);
            }
            let is_right: Vec<bool> =
                (0..depth).map(|i| (bits >> i) & 1 == 1).collect();
            merkle_openings.push(CompactMerkleOpening {
                leaf,
                sibling_digests,
                is_right,
            });
        }
        let seed = CompactInnerSeed {
            trace_cap,
            quotient_cap,
            random_cap,
            fri_commit_caps,
            trace_local,
            trace_next,
            quotient_opened,
            random_opened,
            rand_openings,
            ood_pow_witness,
            batch_pow_witness,
            commit_pow_witnesses,
            query_pow_witness,
            final_poly,
            fold_initials,
            fold_siblings,
            merkle_openings,
        };
        validate_seed_shapes(&seed)?;
        inners.push(seed);
    }
    let outer_proof = r.read_bytes(MAX_STARK_BATCH_PROOF_BYTES)?;
    if r.pos != r.data.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(UnifiedCompactProof {
        network,
        binding_digest,
        inners,
        outer_proof,
    })
}

type InnerCap = MerkleCap<Val, [Val; 8]>;

fn quotient_domains_for(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
) -> Result<
    (
        TwoAdicMultiplicativeCoset<Val>,
        TwoAdicMultiplicativeCoset<Val>,
        Vec<TwoAdicMultiplicativeCoset<Val>>,
        Vec<TwoAdicMultiplicativeCoset<Val>>,
    ),
    LedgerError,
> {
    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let base_degree_bits = EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << EXPECTED_INNER_PROOF_DEGREE_BITS;
    let trace_domain = <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
        pcs, ext_degree,
    );
    let init_trace_domain =
        <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
            pcs, base_degree,
        );
    let layout = AirLayout {
        main_width: <BatchTransferAir as BaseAir<Val>>::width(&air),
        num_public_values: <BatchTransferAir as BaseAir<Val>>::num_public_values(&air),
        num_periodic_columns: <BatchTransferAir as BaseAir<Val>>::num_periodic_columns(&air),
        ..Default::default()
    };
    let log_num_quotient_chunks = get_log_num_quotient_chunks_for_domain::<Val, _>(
        &air,
        layout,
        init_trace_domain,
        config.is_zk(),
    );
    let num_quotient_chunks = 1usize << (log_num_quotient_chunks + config.is_zk());
    if num_quotient_chunks != INNER_NUM_QUOTIENT_CHUNKS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let quotient_domain_size = ext_degree << log_num_quotient_chunks;
    let quotient_domain = trace_domain
        .try_create_disjoint_domain(quotient_domain_size)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let quotient_chunks_domains = quotient_domain.split_domains(num_quotient_chunks);
    let randomized_domains: Vec<TwoAdicMultiplicativeCoset<Val>> = quotient_chunks_domains
        .iter()
        .map(|d| {
            <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
                pcs,
                d.size() << config.is_zk(),
            )
        })
        .collect();
    Ok((
        trace_domain,
        init_trace_domain,
        quotient_chunks_domains,
        randomized_domains,
    ))
}

/// Derive `Z_H(zeta)` and the 8 quotient Lagrange weights
/// `zps` from `zeta` alone (exact formulas of
/// `extract_inner_ood_claim` over the pinned inner domains).
fn derive_zh_and_zps(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    zeta: Challenge,
) -> Result<(Challenge, Vec<Challenge>), LedgerError> {
    let (_, init_trace_domain, quotient_chunks_domains, _) =
        quotient_domains_for(network, statement)?;
    let z_h = init_trace_domain.vanishing_poly_at_point(zeta);
    let quotient_zps: Vec<Challenge> = quotient_chunks_domains
        .iter()
        .enumerate()
        .map(|(i, domain)| {
            quotient_chunks_domains
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, other)| {
                    other.vanishing_poly_at_point(zeta)
                        * other
                            .vanishing_poly_at_point(domain.first_point())
                            .inverse()
                })
                .product()
        })
        .collect();
    Ok((z_h, quotient_zps))
}

/// `AirBuilder` that evaluates every `BatchTransferAir`
/// constraint at `zeta` and records each residual in exact
/// `VerifierConstraintFolder` order (mirrors the private
/// collecting folder of `recursive_ood_air.rs`, which the
/// `P3U3` extraction uses to build `ood.constraints`).
struct CollectingFolder<'a> {
    trace_local: &'a [Challenge],
    trace_next: &'a [Challenge],
    empty_pre: RowWindow<'a, Challenge>,
    periodic_values: &'a [Challenge],
    public_values: &'a [Val],
    is_first_row: Challenge,
    is_last_row: Challenge,
    is_transition: Challenge,
    constraints: Vec<Challenge>,
}

impl<'a> AirBuilder for CollectingFolder<'a> {
    type F = Val;
    type Expr = Challenge;
    type Var = Challenge;
    type PreprocessedWindow = RowWindow<'a, Challenge>;
    type MainWindow = RowWindow<'a, Challenge>;
    type PublicVar = Val;
    type PeriodicVar = Challenge;

    fn main(&self) -> Self::MainWindow {
        RowWindow::from_two_rows(self.trace_local, self.trace_next)
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.empty_pre
    }
    fn is_first_row(&self) -> Self::Expr {
        self.is_first_row
    }
    fn is_last_row(&self) -> Self::Expr {
        self.is_last_row
    }
    fn is_transition(&self) -> Self::Expr {
        self.is_transition
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.constraints.push(x.into());
    }
    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }
    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.periodic_values
    }
}

/// Recompute the exact `ood.constraints` vector from
/// `(statement, zeta, trace_local, trace_next)`: periodic
/// columns are evaluated at `zeta` by the exact barycentric
/// formula of `extract_inner_ood_claim`, then the inner AIR
/// is evaluated with the collecting folder above.
fn recompute_ood_constraints(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    zeta: Challenge,
    trace_local: &[Challenge],
    trace_next: &[Challenge],
) -> Result<Vec<Challenge>, LedgerError> {
    if trace_local.len() != INNER_AIR_WIDTH || trace_next.len() != INNER_AIR_WIDTH {
        return Err(LedgerError::InvalidStarkProof);
    }
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let (_, init_trace_domain, _, _) = quotient_domains_for(network, statement)?;
    let base_degree_bits = EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let periodic_cols = <BatchTransferAir as BaseAir<Val>>::periodic_columns(&air);
    let z_h = init_trace_domain.vanishing_poly_at_point(zeta);
    let g_base = init_trace_domain.first_point();
    let g_base_n = g_base.exp_u64(base_degree as u64);
    let denom_inv = Challenge::from(Val::from_usize(base_degree) * g_base_n).inverse();
    let g_step = init_trace_domain.next_point(g_base)
        .ok_or(LedgerError::InvalidStarkProof)? * g_base.inverse();
    let mut pows = Vec::with_capacity(base_degree);
    let mut cur = g_base;
    for _ in 0..base_degree {
        pows.push(cur);
        cur *= g_step;
    }
    let weights: Vec<Challenge> = pows
        .iter()
        .map(|&pt| {
            let pt_ext = Challenge::from(pt);
            (z_h * denom_inv) * pt_ext * (zeta - pt_ext).inverse()
        })
        .collect();
    let mut periodic_at_zeta = Vec::with_capacity(periodic_cols.len());
    for col in periodic_cols.iter() {
        let mut acc = Challenge::ZERO;
        for (i, &val) in col.iter().enumerate() {
            if val != Val::ZERO {
                acc += weights[i] * Challenge::from(val);
            }
        }
        periodic_at_zeta.push(acc);
    }
    let sels = init_trace_domain.selectors_at_point(zeta);
    let empty: [Challenge; 0] = [];
    let mut folder = CollectingFolder {
        trace_local,
        trace_next,
        empty_pre: RowWindow::from_two_rows(&empty, &empty),
        periodic_values: &periodic_at_zeta,
        public_values: &pi,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        constraints: Vec::new(),
    };
    <BatchTransferAir as Air<CollectingFolder<'_>>>::eval(&air, &mut folder);
    if folder.constraints.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(folder.constraints)
}

fn reverse_bits_len(x: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - len)
    }
}

fn reversed_points(start: Val, log_arity: usize, arity: usize) -> Vec<Val> {
    let w = Val::two_adic_generator(log_arity);
    let mut xs = Vec::with_capacity(arity);
    let mut cur = start;
    for _ in 0..arity {
        xs.push(cur);
        cur *= w;
    }
    if arity > 1 {
        let log_n = arity.trailing_zeros() as usize;
        let orig = xs.clone();
        for i in 0..arity {
            xs[reverse_bits_len(i, log_n)] = orig[i];
        }
    }
    xs
}

/// Recompute every FRI round's coset `points` and incoming
/// `position` from `(query_index, log_arities)` alone: the
/// exact domain-index evolution of
/// `extract_real_inner_fri_fold_chains` over the pinned
/// inner FRI geometry (`log_global = 15`, final log `5`).
fn recompute_fri_points_positions(
    query_index: usize,
    log_arities: &[usize],
) -> Result<Vec<(Vec<Val>, usize)>, LedgerError> {
    let log_global = EXPECTED_INNER_PROOF_DEGREE_BITS + BATCH_FRI_LOG_BLOWUP;
    let log_final = BATCH_FRI_LOG_BLOWUP + BATCH_FRI_LOG_FINAL_POLY_LEN;
    let mut out = Vec::with_capacity(log_arities.len());
    let mut domain_index = query_index;
    let mut log_current = log_global;
    for &log_arity in log_arities {
        if log_arity != 1 && log_arity != 3 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let arity = 1usize << log_arity;
        let position = domain_index % arity;
        let parent_index = domain_index >> log_arity;
        let log_folded = log_current
            .checked_sub(log_arity)
            .ok_or(LedgerError::InvalidStarkProof)?;
        let subgroup_start = Val::two_adic_generator(log_folded + log_arity)
            .exp_u64(reverse_bits_len(parent_index, log_folded) as u64);
        out.push((reversed_points(subgroup_start, log_arity, arity), position));
        domain_index = parent_index;
        log_current = log_folded;
    }
    if log_current != log_final {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(out)
}

#[derive(Clone)]
struct RecordingPerm {
    inner: Poseidon2BabyBear<24>,
    log: Arc<Mutex<Vec<(Poseidon2State, Poseidon2State)>>>,
}

impl RecordingPerm {
    fn new() -> (Self, Arc<Mutex<Vec<(Poseidon2State, Poseidon2State)>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner: default_babybear_poseidon2_24(),
                log: Arc::clone(&log),
            },
            log,
        )
    }
}

impl Permutation<Poseidon2State> for RecordingPerm {
    fn permute_mut(&self, input: &mut Poseidon2State) {
        let before = *input;
        self.inner.permute_mut(input);
        let after = *input;
        self.log.lock().expect("recording lock").push((before, after));
    }
}

impl CryptographicPermutation<Poseidon2State> for RecordingPerm {}

fn inner_fri_params() -> FriParameters<InnerChallengeMmcs> {
    let perm = default_babybear_poseidon2_24();
    let hash = InnerFieldHash::new(perm.clone());
    let compress = crate::inner_config::InnerCompress::new(perm);
    let challenge_val_mmcs = InnerValMmcs::new(hash, compress, 0, StdRng::seed_from_u64(0));
    let challenge_mmcs = InnerChallengeMmcs::new(challenge_val_mmcs);
    FriParameters {
        log_blowup: BATCH_FRI_LOG_BLOWUP,
        log_final_poly_len: BATCH_FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: BATCH_FRI_MAX_LOG_ARITY,
        num_queries: BATCH_FRI_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: BATCH_FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    }
}

/// Replay the exact inner `DuplexChallenger` transcript
/// from a compact seed: the same `StarkVerifierTranscript`
/// constraint / OOD phases and `PcsVerifierTranscript` /
/// FRI verifier transcript phases that
/// `record_inner_proof_sponge_transcript` drives through a
/// full inner verification, but over a recording
/// permutation and without any Merkle opening data (the
/// PCS/FRI transcript phases never absorb it). Returns the
/// reconstructed sponge transcript plus every squeezed
/// value the claim set duplicates on the `P3U3` wire:
/// `(sponge, pcs_alpha, fri_betas, query_indices,
/// log_arities)`.
#[allow(clippy::type_complexity)]
fn replay_sponge_transcript_inner(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    seed: &CompactInnerSeed,
) -> Result<
    (
        DuplexSpongeTranscript,
        Challenge,
        Vec<Challenge>,
        Vec<usize>,
        Vec<usize>,
    ),
    LedgerError,
> {
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();
    let (trace_domain, init_trace_domain, _, randomized_domains) =
        quotient_domains_for(network, statement)?;
    let base_degree_bits = EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET;
    let ext_degree = 1usize << EXPECTED_INNER_PROOF_DEGREE_BITS;
    let _ = ext_degree;
    let trace_commit: InnerCap = MerkleCap::new(vec![seed.trace_cap]);
    let quotient_commit: InnerCap = MerkleCap::new(vec![seed.quotient_cap]);
    let random_commit: InnerCap = MerkleCap::new(vec![seed.random_cap]);
    type RecChallenger = DuplexChallenger<Val, RecordingPerm, 24, 16>;
    let (rec_perm, rec_log) = RecordingPerm::new();
    let mut challenger = RecChallenger::new(rec_perm);
    let mut transcript = StarkVerifierTranscript::<RecChallenger, Val, Challenge>::new(
        &mut challenger,
        StarkShape::new::<Val, BatchTransferAir>(
            &air,
            0,
            EXPECTED_INNER_PROOF_DEGREE_BITS,
            base_degree_bits,
            INNER_NUM_QUOTIENT_CHUNKS,
            true,
            config.ood_proof_of_work_bits(),
        ),
    );
    let alpha = transcript
        .constraint_phase(trace_commit.clone(), None, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let alpha_step_idx = rec_log
        .lock()
        .expect("recording lock")
        .len()
        .saturating_sub(1);
    let zeta = transcript
        .ood_phase(
            quotient_commit.clone(),
            Some(random_commit.clone()),
            seed.ood_pow_witness,
        )
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let zeta_step_idx = rec_log
        .lock()
        .expect("recording lock")
        .len()
        .saturating_sub(1);
    let zeta_next = init_trace_domain
        .next_point(zeta)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let rand_at = |round: usize, mat: usize, pt: usize| -> Result<&Vec<Challenge>, LedgerError> {
        seed.rand_openings
            .get(round)
            .and_then(|r| r.get(mat))
            .and_then(|m| m.get(pt))
            .ok_or(LedgerError::InvalidStarkProof)
    };
    let extend = |vals: &[Challenge], rand: &[Challenge]| -> Vec<Challenge> {
        vals.iter().chain(rand.iter()).copied().collect()
    };
    let mut quotient_mats: Vec<(
        TwoAdicMultiplicativeCoset<Val>,
        Vec<(Challenge, Vec<Challenge>)>,
    )> = Vec::with_capacity(INNER_NUM_QUOTIENT_CHUNKS);
    for i in 0..INNER_NUM_QUOTIENT_CHUNKS {
        quotient_mats.push((
            randomized_domains[i],
            vec![(zeta, extend(&seed.quotient_opened[i], rand_at(2, i, 0)?))],
        ));
    }
    let claims: Vec<CommitmentOpening<Challenge, InnerCap, TwoAdicMultiplicativeCoset<Val>>> =
        vec![
            (
                random_commit.clone(),
                vec![(
                    trace_domain,
                    vec![(zeta, extend(&seed.random_opened, rand_at(0, 0, 0)?))],
                )],
            )
                .into(),
            (
                trace_commit.clone(),
                vec![(
                    trace_domain,
                    vec![
                        (zeta, extend(&seed.trace_local, rand_at(1, 0, 0)?)),
                        (zeta_next, extend(&seed.trace_next, rand_at(1, 0, 1)?)),
                    ],
                )],
            )
                .into(),
            (quotient_commit.clone(), quotient_mats).into(),
        ];
    let fri_params = inner_fri_params();
    let mut input_log_heights: Vec<usize> = claims
        .iter()
        .flat_map(|c| {
            c.matrices
                .iter()
                .map(|m| (m.domain.size().trailing_zeros() as usize) + BATCH_FRI_LOG_BLOWUP)
        })
        .collect();
    input_log_heights.sort_unstable_by(|a, b| b.cmp(a));
    input_log_heights.dedup();
    let log_global_max_height = *input_log_heights
        .first()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let log_arities = fold_schedule(
        &input_log_heights,
        fri_params.log_blowup + fri_params.log_final_poly_len,
        fri_params.max_log_arity,
    );
    if log_arities.is_empty() || log_arities.len() != seed.fri_commit_caps.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let commit_commits: Vec<InnerCap> = seed
        .fri_commit_caps
        .iter()
        .map(|cap| MerkleCap::new(vec![*cap]))
        .collect();
    let pcs_result = transcript.delegate(|challenger| -> Result<
        (Challenge, Vec<Challenge>, Vec<usize>),
        LedgerError,
    > {
        let mut pcs_tx = PcsVerifierTranscript::<RecChallenger, Val, Challenge>::new(
            challenger,
            PcsShape::from_claims(&fri_params, &claims),
        );
        pcs_tx
            .claimed_openings(&claims)
            .map_err(|_| LedgerError::InvalidStarkProof)?;
        let pcs_alpha = pcs_tx
            .batch_phase(Some(seed.batch_pow_witness))
            .map_err(|_| LedgerError::InvalidStarkProof)?;
        let fri_result = pcs_tx.delegate(|challenger| -> Result<
            (Vec<Challenge>, Vec<usize>),
            LedgerError,
        > {
            let mut fri_tx = FriVerifierTranscript::<RecChallenger, Val, Challenge>::new(
                challenger,
                FriShape::with_schedule(&fri_params, log_arities.clone(), log_global_max_height),
            );
            let betas = fri_tx
                .commit_rounds(&commit_commits, &seed.commit_pow_witnesses)
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            let indices = fri_tx
                .query_phase(&seed.final_poly, Some(seed.query_pow_witness))
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            fri_tx.finish();
            Ok((betas, indices))
        });
        let (betas, indices) = fri_result?;
        pcs_tx.finish();
        Ok((pcs_alpha, betas, indices))
    });
    transcript.finish();
    let (pcs_alpha, betas, indices) = pcs_result?;
    if betas.len() != log_arities.len() || indices.len() != BATCH_FRI_NUM_QUERIES {
        return Err(LedgerError::InvalidStarkProof);
    }
    let raw_calls = rec_log.lock().expect("recording lock").clone();
    if raw_calls.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut steps = Vec::with_capacity(raw_calls.len());
    let mut prev_out: Poseidon2State = [Val::ZERO; W];
    let last_idx = raw_calls.len() - 1;
    for (idx, (before, after)) in raw_calls.iter().enumerate() {
        let (num_absorbed, absorb_rate) = if *before == prev_out {
            (0u8, [Val::ZERO; SPONGE_RATE])
        } else {
            let len_diff = (before[SPONGE_RATE] - prev_out[SPONGE_RATE]).as_canonical_u32();
            if len_diff == 0 || len_diff > SPONGE_RATE as u32 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let k = len_diff as usize;
            if before[k..SPONGE_RATE].iter().any(|&v| v != Val::ZERO) {
                return Err(LedgerError::InvalidStarkProof);
            }
            if before[SPONGE_RATE + 1..W] != prev_out[SPONGE_RATE + 1..W] {
                return Err(LedgerError::InvalidStarkProof);
            }
            let rate: [Val; SPONGE_RATE] = core::array::from_fn(|j| before[j]);
            (k as u8, rate)
        };
        let check_output_rate =
            if idx == alpha_step_idx || idx == zeta_step_idx || idx == last_idx {
                Some(core::array::from_fn(|j| after[j]))
            } else {
                None
            };
        steps.push(DuplexSpongeStep {
            num_absorbed,
            absorb_rate,
            check_output_rate,
        });
        prev_out = *after;
    }
    Ok((
        DuplexSpongeTranscript {
            steps,
            alpha,
            zeta,
        },
        pcs_alpha,
        betas,
        indices,
        log_arities,
    ))
}

/// Panic-barrier wrapper: a tampered seed can make a
/// Plonky3 transcript phase fail mid-replay, and the
/// transcript's `VerifierState` drop then panics instead of
/// returning the error. The barrier converts every such
/// panic into `InvalidStarkProof`, failing closed exactly
/// like the inner-proof verifiers do.
#[allow(clippy::type_complexity)]
fn replay_sponge_transcript(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    seed: &CompactInnerSeed,
) -> Result<
    (
        DuplexSpongeTranscript,
        Challenge,
        Vec<Challenge>,
        Vec<usize>,
        Vec<usize>,
    ),
    LedgerError,
> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        replay_sponge_transcript_inner(network, statement, seed)
    })) {
        Ok(res) => res,
        Err(_) => Err(LedgerError::InvalidStarkProof),
    }
}

/// Reconstruct the EXACT [`RecursiveAggregateInnerClaim`]
/// of one inner proof from its compact seed and the
/// verifier-supplied statement. Every derived field is
/// recomputed deterministically; the caller then runs the
/// unchanged cross-binding and outer STARK verifiers over
/// the result, so any seed inconsistency fails there.
pub fn reconstruct_compact_inner(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    seed: &CompactInnerSeed,
) -> Result<RecursiveAggregateInnerClaim, LedgerError> {
    validate_seed_shapes(seed)?;
    let (sponge, pcs_alpha, fri_betas, query_indices, log_arities) =
        replay_sponge_transcript(network, statement, seed)?;
    let alpha = sponge.alpha;
    let zeta = sponge.zeta;
    if seed.fold_initials.len() != query_indices.len()
        || seed.fold_siblings.len() != query_indices.len()
        || seed.commit_pow_witnesses.len() != fri_betas.len()
        || seed.fri_commit_caps.len() != fri_betas.len()
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    let (z_h, quotient_zps) = derive_zh_and_zps(network, statement, zeta)?;
    let mut quotient_chunks = Vec::with_capacity(INNER_NUM_QUOTIENT_CHUNKS);
    for chunk in &seed.quotient_opened {
        quotient_chunks.push(
            <Challenge as ExtensionField<Val>>::from_ext_basis_coefficients(chunk)
                .ok_or(LedgerError::InvalidStarkProof)?,
        );
    }
    let constraints = recompute_ood_constraints(
        network,
        statement,
        zeta,
        &seed.trace_local,
        &seed.trace_next,
    )?;
    let ood = RecursiveOodClaim {
        alpha,
        z_h,
        quotient_zps: quotient_zps.clone(),
        quotient_chunks: quotient_chunks.clone(),
        constraints,
    };
    let recomposed: Challenge = quotient_zps
        .iter()
        .zip(quotient_chunks.iter())
        .map(|(&w, &q)| w * q)
        .sum();
    let quotient_opening = FriQuotientOpening {
        steps: quotient_zps
            .iter()
            .zip(quotient_chunks.iter())
            .map(|(&coeff, &chunk)| FriQuotientStep { chunk, coeff })
            .collect(),
        recomposed,
    };
    let mut fold_openings = Vec::with_capacity(query_indices.len());
    for (q, &query_index) in query_indices.iter().enumerate() {
        let points_positions = recompute_fri_points_positions(query_index, &log_arities)?;
        let rounds_seed = &seed.fold_siblings[q];
        if rounds_seed.len() != log_arities.len()
            || points_positions.len() != log_arities.len()
        {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut cur = seed.fold_initials[q];
        let initial = cur;
        let mut rounds = Vec::with_capacity(log_arities.len());
        for (r, (points, position)) in points_positions.into_iter().enumerate() {
            let arity = points.len();
            let sibs = &rounds_seed[r];
            if sibs.len() + 1 != arity || position >= arity {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut evals = vec![Challenge::ZERO; arity];
            evals[position] = cur;
            let mut sib_iter = sibs.iter();
            for (slot, eval) in evals.iter_mut().enumerate() {
                if slot != position {
                    *eval = *sib_iter.next().ok_or(LedgerError::InvalidStarkProof)?;
                }
            }
            let beta = fri_betas[r];
            let folded = tree_fold_native(&evals, &beta, &points)
                .ok_or(LedgerError::InvalidStarkProof)?;
            rounds.push(FriFoldRound {
                evals,
                beta,
                points,
                position,
                folded,
            });
            cur = folded;
        }
        fold_openings.push(FriFoldOpening {
            initial,
            rounds,
            final_value: cur,
        });
    }
    let witness = RecursiveInnerWitness {
        network,
        degree_bits: EXPECTED_INNER_PROOF_DEGREE_BITS,
        trace_cap: seed.trace_cap,
        quotient_cap: seed.quotient_cap,
        random_cap: seed.random_cap,
        fri_commit_caps: seed.fri_commit_caps.clone(),
        alpha,
        zeta,
        recomposed_quotient: recomposed,
        num_fri_queries: query_indices.len(),
    };
    let fri = FriFoldExtraction {
        witness,
        pcs_alpha,
        fri_betas,
        query_indices,
        log_arities,
        fold_openings,
        quotient_opening,
        final_poly: seed.final_poly.clone(),
    };
    let mut merkle_openings = Vec::with_capacity(seed.merkle_openings.len());
    for op in &seed.merkle_openings {
        let steps: Vec<([Val; 8], bool)> = op
            .sibling_digests
            .iter()
            .copied()
            .zip(op.is_right.iter().copied())
            .collect();
        let root = fold_truncated_merkle_path(&op.leaf, &steps);
        merkle_openings.push(Poseidon2MerkleOpening {
            leaf: op.leaf,
            root,
            steps,
        });
    }
    Ok(RecursiveAggregateInnerClaim {
        sponge,
        ood,
        fri,
        merkle_openings,
    })
}

/// Reconstruct every inner claim of a decoded compact
/// proof against the verifier-supplied statements.
pub fn reconstruct_unified_compact_inners(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    proof: &UnifiedCompactProof,
) -> Result<Vec<RecursiveAggregateInnerClaim>, LedgerError> {
    if statements.len() != proof.inners.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut inners = Vec::with_capacity(statements.len());
    for (statement, seed) in statements.iter().zip(proof.inners.iter()) {
        inners.push(reconstruct_compact_inner(network, statement, seed)?);
    }
    Ok(inners)
}

fn check_statement_batch(
    statements: &[PrivateTransferStatement],
) -> Result<(), LedgerError> {
    if statements.is_empty() || statements.len() > MAX_COMPACT_BATCH {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut seen_nfs: HashSet<[u8; 32]> = HashSet::with_capacity(statements.len() * 2);
    let mut seen_cms: HashSet<[u8; 32]> = HashSet::with_capacity(statements.len() * 2);
    for stmt in statements {
        validate_statement_shape(stmt)?;
        StarkDigest::from_bytes(&stmt.merkle_root)?;
        for nf in &stmt.nullifiers {
            StarkDigest::from_bytes(nf)?;
            if !seen_nfs.insert(*nf) {
                return Err(LedgerError::DuplicateNullifierInTx);
            }
        }
        for cm in &stmt.new_commitments {
            StarkDigest::from_bytes(cm)?;
            if *cm == EMPTY_LEAF {
                return Err(LedgerError::InvalidNoteCommitment);
            }
            if !seen_cms.insert(*cm) {
                return Err(LedgerError::DuplicateNoteCommitment);
            }
        }
    }
    Ok(())
}

fn seed_from_inner_proof(
    inner_proof_bytes: &[u8],
    full: &RecursiveAggregateInnerClaim,
) -> Result<CompactInnerSeed, LedgerError> {
    let proof = decode_inner_proof(inner_proof_bytes)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let (rand_openings, fri_proof) = &proof.opening_proof;
    let trace_cap = proof.commitments.trace.roots()[0];
    let quotient_cap = proof.commitments.quotient_chunks.roots()[0];
    let random_cap = proof
        .commitments
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?
        .roots()[0];
    if trace_cap != full.fri.witness.trace_cap
        || quotient_cap != full.fri.witness.quotient_cap
        || random_cap != full.fri.witness.random_cap
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    let trace_next = proof
        .opened_values
        .trace_next
        .clone()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let random_opened = proof
        .opened_values
        .random
        .clone()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let mut fold_initials = Vec::with_capacity(full.fri.fold_openings.len());
    let mut fold_siblings = Vec::with_capacity(full.fri.fold_openings.len());
    for op in &full.fri.fold_openings {
        fold_initials.push(op.initial);
        let mut rounds = Vec::with_capacity(op.rounds.len());
        for round in &op.rounds {
            let mut sibs = Vec::with_capacity(round.evals.len().saturating_sub(1));
            for (slot, eval) in round.evals.iter().enumerate() {
                if slot != round.position {
                    sibs.push(*eval);
                }
            }
            rounds.push(sibs);
        }
        fold_siblings.push(rounds);
    }
    let merkle_openings = full
        .merkle_openings
        .iter()
        .map(|op| CompactMerkleOpening {
            leaf: op.leaf,
            sibling_digests: op.steps.iter().map(|(sib, _)| *sib).collect(),
            is_right: op.steps.iter().map(|(_, r)| *r).collect(),
        })
        .collect();
    let seed = CompactInnerSeed {
        trace_cap,
        quotient_cap,
        random_cap,
        fri_commit_caps: full.fri.witness.fri_commit_caps.clone(),
        trace_local: proof.opened_values.trace_local.clone(),
        trace_next,
        quotient_opened: proof.opened_values.quotient_chunks.clone(),
        random_opened,
        rand_openings: rand_openings.clone(),
        ood_pow_witness: proof.ood_pow_witness,
        batch_pow_witness: fri_proof.batch_pow_witness,
        commit_pow_witnesses: fri_proof.commit_pow_witnesses.clone(),
        query_pow_witness: fri_proof.query_pow_witness,
        final_poly: full.fri.final_poly.clone(),
        fold_initials,
        fold_siblings,
        merkle_openings,
    };
    validate_seed_shapes(&seed)?;
    Ok(seed)
}

/// Aggregate a batch of independent users' `P3I3` inner
/// proofs into ONE compact `P3U4` proof: the same single
/// unified outer STARK proof as `P3U3`, with every inner
/// claim replaced by its compact seed. The aggregator
/// fully verifies every inner proof (through the Phase
/// 2B-2/2B-3 extractions), cross-checks the reconstructed
/// claim against the extracted claim field-by-field, and
/// only then proves.
pub fn prove_unified_compact_batch(
    network: LedgerNetwork,
    inner_entries: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_entries.is_empty() || inner_entries.len() > MAX_COMPACT_BATCH {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let statements: Vec<PrivateTransferStatement> =
        inner_entries.iter().map(|(s, _)| s.clone()).collect();
    check_statement_batch(&statements)?;
    for (_, proof_bytes) in inner_entries {
        if proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
            return Err(LedgerError::ProofTooLarge);
        }
    }
    let mut inners: Vec<RecursiveAggregateInnerClaim> =
        Vec::with_capacity(inner_entries.len());
    let mut seeds: Vec<CompactInnerSeed> = Vec::with_capacity(inner_entries.len());
    for (statement, inner_proof_bytes) in inner_entries {
        let sponge = record_inner_proof_sponge_transcript(
            network,
            statement,
            inner_proof_bytes,
        )?;
        let ood = extract_inner_ood_claim(network, statement, inner_proof_bytes)?;
        let fri = extract_real_inner_fri_fold_chains(
            network,
            statement,
            inner_proof_bytes,
        )?;
        let merkle_openings =
            extract_real_inner_merkle_openings(inner_proof_bytes, &fri.query_indices)?;
        let full = RecursiveAggregateInnerClaim {
            sponge,
            ood,
            fri,
            merkle_openings,
        };
        verify_inner_cross_binding(network, statement, &full)?;
        let seed = seed_from_inner_proof(inner_proof_bytes, &full)?;
        // The compact seed must reconstruct the extracted
        // claim EXACTLY, or the verifier could never accept
        // what the prover is about to prove.
        let reconstructed = reconstruct_compact_inner(network, statement, &seed)?;
        if reconstructed != full {
            return Err(LedgerError::InvalidStarkProof);
        }
        inners.push(full);
        seeds.push(seed);
    }
    let binding_digest = compute_unified_binding_digest_v4(network, &statements, &inners)?;
    let height = unified_trace_height(&inners).ok_or(LedgerError::InvalidPrivateStatement)?;
    let trace = build_unified_trace(&inners)?;
    let pi_u32 = build_unified_public_inputs(network, &inners)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = UnifiedRecursiveAir::new(&inners)?;
    let log_q = unified_log_num_quotient_chunks(&air, height)?;
    if log_q > 2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let config = batch_prover_config();
    let proof = p3_uni_stark::prove(&config, &air, trace, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if proof.opened_values.quotient_chunks.len() != unified_num_quotient_chunks(log_q) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let outer_proof = encode_unified_outer_proof(&proof)?;
    let compact = UnifiedCompactProof {
        network,
        binding_digest,
        inners: seeds,
        outer_proof,
    };
    encode_unified_compact_proof(&compact)
}

/// Fail-closed verifier for a `P3U4` compact proof against
/// only `(network, statements, proof_bytes)`. Reconstructs
/// the exact `P3U3` claim set from the compact seeds, then
/// runs the EXACT SAME cross-binding checks, V4 binding
/// digest, and single outer `UnifiedRecursiveAir` STARK
/// verification as the `P3U3` verifier.
pub fn verify_unified_compact_batch(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof_bytes.len() > MAX_COMPACT_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    check_statement_batch(statements)?;
    let proof = decode_unified_compact_proof(proof_bytes)?;
    if proof.network != network {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof.inners.len() != statements.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let inners = reconstruct_unified_compact_inners(network, statements, &proof)?;
    for (statement, inner) in statements.iter().zip(inners.iter()) {
        verify_inner_cross_binding(network, statement, inner)?;
    }
    let expected_digest = compute_unified_binding_digest_v4(network, statements, &inners)?;
    if expected_digest != proof.binding_digest {
        return Err(LedgerError::InvalidStarkProof);
    }
    let height = unified_trace_height(&inners).ok_or(LedgerError::InvalidStarkProof)?;
    let expected_degree_bits =
        unified_expected_degree_bits(&inners).ok_or(LedgerError::InvalidStarkProof)?;
    let pi_u32 = build_unified_public_inputs(network, &inners)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let outer = decode_unified_outer_proof(&proof.outer_proof)?;
    if outer.degree_bits != expected_degree_bits {
        return Err(LedgerError::InvalidStarkProof);
    }
    let air = UnifiedRecursiveAir::new(&inners)?;
    let log_q = unified_log_num_quotient_chunks(&air, height)?;
    if log_q > 2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    if outer.opened_values.quotient_chunks.len() != unified_num_quotient_chunks(log_q) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let config = batch_verifier_config();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &outer, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        _ => Err(LedgerError::InvalidStarkProof),
    }
}
