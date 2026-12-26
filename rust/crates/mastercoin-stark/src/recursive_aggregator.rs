//! Phase 2B-4 recursive STARK aggregator: cross-bound `P3A3` proof that
//! closes the mix-and-match substitution gap between the four Phase
//! 2B-3 outer SHA-256-FRI recursive verifier AIRs.
//!
//! # The gap this module closes
//!
//! Phase 2B-3 shipped four independently-verified outer proofs
//! (`DuplexSpongeAir`, `RecursiveOodAir`, `FriFoldAir`,
//! `Poseidon2MerkleAir`). Verified independently, a malicious
//! aggregator could combine the sponge proof of user batch A with the
//! OOD / FRI / Merkle proofs of user batch B, or splice mismatched
//! `alpha`, `zeta`, FRI `beta`s, commitment caps, or statements across
//! the four proofs, and every individual verifier would still accept
//! its own piece. This module binds all four sub-proofs to ONE
//! canonical, cross-checked claim set under a single SHA-256
//! [`compute_aggregate_binding_digest`], so any transplanted sub-proof
//! or spliced claim fails verification.
//!
//! # What is proven where (honest scope)
//!
//! Proven in-circuit by the four outer SHA-256-FRI STARKs (each with
//! 8 hiding quotient chunks, `PROTO_V3_AGG_0/1`):
//! - `sponge_proof` (`DuplexSpongeAir`): every Poseidon2 duplexing step
//!   of every recorded inner `DuplexChallenger` transcript, with the
//!   squeezed output rates pinned on the `alpha`, `zeta`, and final
//!   steps.
//! - `ood_proof` (`RecursiveOodAir`): `F_{p^5}` quotient-chunk
//!   recomposition and OOD constraint Horner folding
//!   (`F(zeta) == Z_H(zeta) * Q(zeta)`) for every inner proof.
//! - `fri_proof` (`FriFoldAir`): every `F_{p^5}` binary / arity-8 FRI
//!   fold round of every query chain, plus quotient recomposition
//!   (per-inner recompositions are concatenated; the in-circuit
//!   accumulator therefore ends at the sum of the per-inner
//!   recomposed quotients, and the verifier checks each per-inner
//!   slice separately).
//! - `merkle_proof` (`Poseidon2MerkleAir`): one real
//!   `InnerValMmcs` (`TruncatedPermutation<Poseidon2BabyBear<24>>`)
//!   Merkle opening per inner commitment tree (random, trace, and
//!   quotient trees), rebuilt from the inner proof's pruned
//!   multi-opening frontier.
//!
//! Checked natively by this module's cross-binding verifier (not
//! in-circuit): the five cross-component invariants listed on
//! [`verify_recursive_inner_batch`], native OOD / FRI-fold / quotient
//! / Merkle-fold re-checks of every stored claim, and the binding
//! digest itself. The digest is an aggregate-level consistency glue:
//! it is recomputed from the verifier-supplied statements and the
//! stored claim set, and each sub-proof is then verified against
//! exactly the claims that hash to it (each outer AIR already commits
//! to its own claims through its own public-input digest). The
//! digest is not itself a public input of any outer AIR.
//!
//! Not claimed: the `P3A3` verifier never sees the inner `P3I3`
//! proofs and does not re-derive OOD constraint residuals or FRI
//! evaluations from them. At prove time the aggregator fully verifies
//! every inner proof natively through the Phase 2B-2/2B-3 extraction
//! functions (each runs Plonky3 verification), so the stored claims
//! are extracted from real verified proofs; the `P3A3` verifier then
//! checks that those claims are mutually consistent, bound to the
//! supplied statements, and proven by the four outer STARKs. The
//! sponge AIR pins only the `alpha`, `zeta`, and final squeezed
//! rates, not every intermediate PCS/FRI squeeze; the aggregator
//! additionally checks every stored FRI round `beta` natively against
//! the extracted `fri_betas`, but intermediate squeezes are not
//! pinned in-circuit.

use std::collections::{BTreeMap, HashSet};

use crate::config::{Challenge, Val};
use crate::ext5_air::{basis_to_challenge, challenge_to_basis};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{inner_verifier_config, InnerChallenger, InnerFieldHash, InnerPcs};
use crate::inner_stark::build_inner_public_inputs;
use crate::inner_transcript::RecursiveInnerWitness;
use crate::params::{
    private_transfers_activated, EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES,
    ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2_merkle_air::{
    fold_truncated_merkle_path, prove_poseidon2_merkle_batch, truncated_poseidon2_compress,
    verify_poseidon2_merkle_batch, Poseidon2MerkleClaim, Poseidon2MerkleOpening,
    MAX_MERKLE_PATH_DEPTH,
};
use crate::public_inputs::validate_statement_shape;
use crate::recursive_fri_air::{
    extract_real_inner_fri_fold_chains, prove_fri_fold_batch, verify_fri_fold_batch,
    verify_fri_fold_opening_native, verify_fri_quotient_opening_native, FriFoldBatchClaim,
    FriFoldChainClaim, FriFoldExtraction, FriFoldOpening, FriQuotientOpening,
};
use crate::recursive_ood_air::{
    extract_inner_ood_claim, prove_recursive_ood_batch, verify_ood_claim_native,
    verify_recursive_ood_batch, RecursiveOodClaim,
};
use crate::recursive_sponge_air::{
    execute_duplex_sponge_native, prove_duplex_sponge_batch, record_inner_proof_sponge_transcript,
    verify_duplex_sponge_batch, DuplexSpongeTranscript, MAX_SPONGE_AIR_STEPS, SPONGE_RATE,
};
use crate::sha256::sha256;
use crate::digest::StarkDigest;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, BABY_BEAR_P, EMPTY_LEAF,
    MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_baby_bear::default_babybear_poseidon2_24;
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::CryptographicHasher;
use p3_uni_stark::StarkGenericConfig;

/// 4-byte magic prefix for compact canonical v3 aggregate proofs.
/// Strictly domain-separated from `P3I3` (inner), `P3B2` (batch),
/// and the v1 bincode proofs.
pub const AGG_PROOF_MAGIC: [u8; 4] = *b"P3A3";

/// Codec version byte stored after [`AGG_PROOF_MAGIC`].
pub const AGG_PROOF_VERSION: u8 = 1;

/// Maximum number of independent inner proofs folded into one
/// `P3A3` aggregate. Capped at 16 so the worst-case outer traces stay
/// inside every Phase 2B-3 AIR budget (sponge steps, OOD rows, FRI
/// fold steps, and Merkle steps each stay below their 4,096 caps for
/// real `P3I3` transcripts of ~148 sponge steps per inner proof).
pub const MAX_RECURSIVE_AGG_BATCH: usize = 16;

/// Maximum serialized byte length for a compact `P3A3` aggregate
/// proof: four outer sub-proofs (each already capped at
/// `MAX_STARK_BATCH_PROOF_BYTES`) plus the cross-bound claim set for
/// at most [`MAX_RECURSIVE_AGG_BATCH`] inner proofs. Decode enforces
/// this bound before any allocation, and every length-prefixed
/// section is additionally bounded against the remaining bytes.
pub const MAX_RECURSIVE_AGG_PROOF_BYTES: usize = 8_388_608;

const MAX_OOD_CONSTRAINTS_PER_CLAIM: usize = 8_192;
const MAX_QUOTIENT_CHUNKS_PER_CLAIM: usize = 64;
const MAX_FOLD_CHAINS_PER_INNER: usize = 256;
const MAX_FOLD_ROUNDS_PER_CHAIN: usize = 16;
const MAX_FRI_BETAS_PER_INNER: usize = 16;
const MAX_FRI_COMMIT_CAPS_PER_INNER: usize = 16;
const MAX_MERKLE_OPENINGS_PER_INNER: usize = 8;

/// Cross-bound claim set for one inner `P3I3` proof: the four
/// independently-extracted views of the same proof (Fiat-Shamir
/// sponge transcript, OOD claim, FRI fold extraction, and real
/// `InnerValMmcs` Merkle openings) that the aggregator cross-checks
/// field-by-field before proving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveAggregateInnerClaim {
    pub sponge: DuplexSpongeTranscript,
    pub ood: RecursiveOodClaim,
    pub fri: FriFoldExtraction,
    pub merkle_openings: Vec<Poseidon2MerkleOpening>,
}

/// One cross-bound recursive aggregate proof: a single binding
/// digest, the cross-checked claim set for every inner proof, and
/// the four outer SHA-256-FRI sub-proofs over exactly those claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveAggregateProof {
    pub network: LedgerNetwork,
    pub binding_digest: [u8; 32],
    pub inners: Vec<RecursiveAggregateInnerClaim>,
    pub sponge_proof: Vec<u8>,
    pub ood_proof: Vec<u8>,
    pub fri_proof: Vec<u8>,
    pub merkle_proof: Vec<u8>,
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
    fn read_u32(&mut self) -> Result<usize, LedgerError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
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
        let mut coeffs = [Val::default(); 5];
        for c in &mut coeffs {
            *c = self.read_val()?;
        }
        Ok(basis_to_challenge(coeffs))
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

/// Encode a [`RecursiveAggregateProof`] into compact canonical
/// `P3A3` bytes.
pub fn encode_recursive_aggregate_proof(
    proof: &RecursiveAggregateProof,
) -> Result<Vec<u8>, LedgerError> {
    if proof.inners.is_empty() || proof.inners.len() > MAX_RECURSIVE_AGG_BATCH {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut w = Writer {
        buf: Vec::with_capacity(65_536),
    };
    w.buf.extend_from_slice(&AGG_PROOF_MAGIC);
    w.push_u8(AGG_PROOF_VERSION);
    w.push_u8(proof.network.tag_byte());
    w.buf.extend_from_slice(&proof.binding_digest);
    w.push_u32(proof.inners.len())?;
    for inner in &proof.inners {
        // Sponge transcript.
        w.push_u32(inner.sponge.steps.len())?;
        for step in &inner.sponge.steps {
            w.push_u8(step.num_absorbed);
            for v in &step.absorb_rate {
                w.push_val(*v);
            }
            match &step.check_output_rate {
                Some(rate) => {
                    w.push_u8(1);
                    for v in rate {
                        w.push_val(*v);
                    }
                }
                None => w.push_u8(0),
            }
        }
        w.push_challenge(&inner.sponge.alpha);
        w.push_challenge(&inner.sponge.zeta);
        // OOD claim.
        w.push_challenge(&inner.ood.alpha);
        w.push_challenge(&inner.ood.z_h);
        if inner.ood.quotient_zps.len() != inner.ood.quotient_chunks.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        w.push_u32(inner.ood.quotient_zps.len())?;
        for x in &inner.ood.quotient_zps {
            w.push_challenge(x);
        }
        for x in &inner.ood.quotient_chunks {
            w.push_challenge(x);
        }
        w.push_u32(inner.ood.constraints.len())?;
        for x in &inner.ood.constraints {
            w.push_challenge(x);
        }
        // FRI witness.
        let wit = &inner.fri.witness;
        w.push_u8(u8::try_from(wit.degree_bits).map_err(|_| LedgerError::InvalidStarkProof)?);
        w.push_digest(&wit.trace_cap);
        w.push_digest(&wit.quotient_cap);
        w.push_digest(&wit.random_cap);
        w.push_u32(wit.fri_commit_caps.len())?;
        for cap in &wit.fri_commit_caps {
            w.push_digest(cap);
        }
        w.push_challenge(&wit.alpha);
        w.push_challenge(&wit.zeta);
        w.push_challenge(&wit.recomposed_quotient);
        w.push_u32(wit.num_fri_queries)?;
        // FRI extraction.
        w.push_challenge(&inner.fri.pcs_alpha);
        w.push_u32(inner.fri.fri_betas.len())?;
        for x in &inner.fri.fri_betas {
            w.push_challenge(x);
        }
        w.push_u32(inner.fri.query_indices.len())?;
        for idx in &inner.fri.query_indices {
            w.push_u32(*idx)?;
        }
        w.push_u32(inner.fri.log_arities.len())?;
        for a in &inner.fri.log_arities {
            w.push_u8(u8::try_from(*a).map_err(|_| LedgerError::InvalidStarkProof)?);
        }
        w.push_u32(inner.fri.fold_openings.len())?;
        for op in &inner.fri.fold_openings {
            w.push_challenge(&op.initial);
            w.push_u32(op.rounds.len())?;
            for round in &op.rounds {
                w.push_u32(round.evals.len())?;
                for x in &round.evals {
                    w.push_challenge(x);
                }
                w.push_challenge(&round.beta);
                if round.points.len() != round.evals.len() {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for p in &round.points {
                    w.push_val(*p);
                }
                w.push_u32(round.position)?;
                w.push_challenge(&round.folded);
            }
            w.push_challenge(&op.final_value);
        }
        w.push_u32(inner.fri.quotient_opening.steps.len())?;
        for step in &inner.fri.quotient_opening.steps {
            w.push_challenge(&step.chunk);
            w.push_challenge(&step.coeff);
        }
        w.push_challenge(&inner.fri.quotient_opening.recomposed);
        w.push_u32(inner.fri.final_poly.len())?;
        for x in &inner.fri.final_poly {
            w.push_challenge(x);
        }
        // Merkle openings.
        w.push_u32(inner.merkle_openings.len())?;
        for op in &inner.merkle_openings {
            w.push_digest(&op.leaf);
            w.push_digest(&op.root);
            w.push_u32(op.steps.len())?;
            for (sib, is_right) in &op.steps {
                w.push_digest(sib);
                w.push_u8(u8::from(*is_right));
            }
        }
    }
    w.push_bytes(&proof.sponge_proof)?;
    w.push_bytes(&proof.ood_proof)?;
    w.push_bytes(&proof.fri_proof)?;
    w.push_bytes(&proof.merkle_proof)?;
    if w.buf.len() > MAX_RECURSIVE_AGG_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(w.buf)
}

/// Decode compact canonical `P3A3` bytes, failing closed on
/// oversize, bad magic or version, non-canonical BabyBear limbs,
/// out-of-bound lengths, truncation, or trailing bytes. Every
/// length-prefixed section is budget-checked against the remaining
/// bytes before any allocation.
pub fn decode_recursive_aggregate_proof(
    bytes: &[u8],
) -> Result<RecursiveAggregateProof, LedgerError> {
    if bytes.len() > MAX_RECURSIVE_AGG_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let mut r = Reader { data: bytes, pos: 0 };
    if r.take(4)? != AGG_PROOF_MAGIC {
        return Err(LedgerError::InvalidStarkProof);
    }
    if r.read_u8()? != AGG_PROOF_VERSION {
        return Err(LedgerError::InvalidStarkProof);
    }
    let network = LedgerNetwork::from_tag_byte(r.read_u8()?)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let mut binding_digest = [0u8; 32];
    binding_digest.copy_from_slice(r.take(32)?);
    let n_inners = r.read_len(MAX_RECURSIVE_AGG_BATCH, 64)?;
    if n_inners == 0 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut inners = Vec::with_capacity(n_inners);
    for _ in 0..n_inners {
        let n_steps = r.read_len(MAX_SPONGE_AIR_STEPS, 66)?;
        let mut steps = Vec::with_capacity(n_steps);
        for _ in 0..n_steps {
            let num_absorbed = r.read_u8()?;
            if usize::from(num_absorbed) > SPONGE_RATE {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut absorb_rate = [Val::default(); SPONGE_RATE];
            for v in &mut absorb_rate {
                *v = r.read_val()?;
            }
            let check_output_rate = match r.read_u8()? {
                0 => None,
                1 => {
                    let mut rate = [Val::default(); SPONGE_RATE];
                    for v in &mut rate {
                        *v = r.read_val()?;
                    }
                    Some(rate)
                }
                _ => return Err(LedgerError::InvalidStarkProof),
            };
            steps.push(crate::recursive_sponge_air::DuplexSpongeStep {
                num_absorbed,
                absorb_rate,
                check_output_rate,
            });
        }
        let sponge = DuplexSpongeTranscript {
            steps,
            alpha: r.read_challenge()?,
            zeta: r.read_challenge()?,
        };
        let ood_alpha = r.read_challenge()?;
        let z_h = r.read_challenge()?;
        let n_q = r.read_len(MAX_QUOTIENT_CHUNKS_PER_CLAIM, 20)?;
        if n_q == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        // Budget both zps and chunks before allocating either.
        r.ensure_bytes(n_q, 40)?;
        let mut quotient_zps = Vec::with_capacity(n_q);
        for _ in 0..n_q {
            quotient_zps.push(r.read_challenge()?);
        }
        let mut quotient_chunks = Vec::with_capacity(n_q);
        for _ in 0..n_q {
            quotient_chunks.push(r.read_challenge()?);
        }
        let n_c = r.read_len(MAX_OOD_CONSTRAINTS_PER_CLAIM, 20)?;
        if n_c == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut constraints = Vec::with_capacity(n_c);
        for _ in 0..n_c {
            constraints.push(r.read_challenge()?);
        }
        let ood = RecursiveOodClaim {
            alpha: ood_alpha,
            z_h,
            quotient_zps,
            quotient_chunks,
            constraints,
        };
        let degree_bits = usize::from(r.read_u8()?);
        let trace_cap = r.read_digest()?;
        let quotient_cap = r.read_digest()?;
        let random_cap = r.read_digest()?;
        let n_caps = r.read_len(MAX_FRI_COMMIT_CAPS_PER_INNER, 32)?;
        let mut fri_commit_caps = Vec::with_capacity(n_caps);
        for _ in 0..n_caps {
            fri_commit_caps.push(r.read_digest()?);
        }
        let witness = RecursiveInnerWitness {
            network,
            degree_bits,
            trace_cap,
            quotient_cap,
            random_cap,
            fri_commit_caps,
            alpha: r.read_challenge()?,
            zeta: r.read_challenge()?,
            recomposed_quotient: r.read_challenge()?,
            num_fri_queries: r.read_u32()?,
        };
        let pcs_alpha = r.read_challenge()?;
        let n_betas = r.read_len(MAX_FRI_BETAS_PER_INNER, 20)?;
        let mut fri_betas = Vec::with_capacity(n_betas);
        for _ in 0..n_betas {
            fri_betas.push(r.read_challenge()?);
        }
        let n_idx = r.read_len(MAX_FOLD_CHAINS_PER_INNER, 4)?;
        let mut query_indices = Vec::with_capacity(n_idx);
        for _ in 0..n_idx {
            query_indices.push(r.read_u32()?);
        }
        let n_ar = r.read_len(MAX_FRI_BETAS_PER_INNER, 1)?;
        let mut log_arities = Vec::with_capacity(n_ar);
        for _ in 0..n_ar {
            log_arities.push(usize::from(r.read_u8()?));
        }
        let n_ops = r.read_len(MAX_FOLD_CHAINS_PER_INNER, 48)?;
        let mut fold_openings = Vec::with_capacity(n_ops);
        for _ in 0..n_ops {
            let initial = r.read_challenge()?;
            let n_rounds = r.read_len(MAX_FOLD_ROUNDS_PER_CHAIN, 48)?;
            if n_rounds == 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut rounds = Vec::with_capacity(n_rounds);
            for _ in 0..n_rounds {
                let n_evals = r.read_u32()?;
                if n_evals != 2 && n_evals != 8 {
                    return Err(LedgerError::InvalidStarkProof);
                }
                r.ensure_bytes(n_evals, 24)?;
                let mut evals = Vec::with_capacity(n_evals);
                for _ in 0..n_evals {
                    evals.push(r.read_challenge()?);
                }
                let beta = r.read_challenge()?;
                let mut points = Vec::with_capacity(n_evals);
                for _ in 0..n_evals {
                    points.push(r.read_val()?);
                }
                let position = r.read_u32()?;
                if position >= n_evals {
                    return Err(LedgerError::InvalidStarkProof);
                }
                let folded = r.read_challenge()?;
                rounds.push(crate::recursive_fri_air::FriFoldRound {
                    evals,
                    beta,
                    points,
                    position,
                    folded,
                });
            }
            fold_openings.push(FriFoldOpening {
                initial,
                rounds,
                final_value: r.read_challenge()?,
            });
        }
        let n_qsteps = r.read_len(MAX_QUOTIENT_CHUNKS_PER_CLAIM, 40)?;
        if n_qsteps == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut qsteps = Vec::with_capacity(n_qsteps);
        for _ in 0..n_qsteps {
            qsteps.push(crate::recursive_fri_air::FriQuotientStep {
                chunk: r.read_challenge()?,
                coeff: r.read_challenge()?,
            });
        }
        let quotient_opening = FriQuotientOpening {
            steps: qsteps,
            recomposed: r.read_challenge()?,
        };
        let n_final = r.read_len(MAX_FRI_BETAS_PER_INNER, 20)?;
        let mut final_poly = Vec::with_capacity(n_final);
        for _ in 0..n_final {
            final_poly.push(r.read_challenge()?);
        }
        let fri = FriFoldExtraction {
            witness,
            pcs_alpha,
            fri_betas,
            query_indices,
            log_arities,
            fold_openings,
            quotient_opening,
            final_poly,
        };
        let n_merk = r.read_len(MAX_MERKLE_OPENINGS_PER_INNER, 65)?;
        if n_merk == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut merkle_openings = Vec::with_capacity(n_merk);
        for _ in 0..n_merk {
            let leaf = r.read_digest()?;
            let root = r.read_digest()?;
            let n_msteps = r.read_len(MAX_MERKLE_PATH_DEPTH, 33)?;
            if n_msteps == 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut msteps = Vec::with_capacity(n_msteps);
            for _ in 0..n_msteps {
                let sib = r.read_digest()?;
                let is_right = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(LedgerError::InvalidStarkProof),
                };
                msteps.push((sib, is_right));
            }
            merkle_openings.push(Poseidon2MerkleOpening {
                leaf,
                root,
                steps: msteps,
            });
        }
        inners.push(RecursiveAggregateInnerClaim {
            sponge,
            ood,
            fri,
            merkle_openings,
        });
    }
    let sponge_proof = r.read_bytes(MAX_STARK_BATCH_PROOF_BYTES)?;
    let ood_proof = r.read_bytes(MAX_STARK_BATCH_PROOF_BYTES)?;
    let fri_proof = r.read_bytes(MAX_STARK_BATCH_PROOF_BYTES)?;
    let merkle_proof = r.read_bytes(MAX_STARK_BATCH_PROOF_BYTES)?;
    if r.pos != r.data.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(RecursiveAggregateProof {
        network,
        binding_digest,
        inners,
        sponge_proof,
        ood_proof,
        fri_proof,
        merkle_proof,
    })
}

fn push_digest_bytes(dst: &mut Vec<u8>, d: &[Val; 8]) {
    for v in d {
        dst.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
    }
}

fn push_challenge_bytes(dst: &mut Vec<u8>, x: &Challenge) {
    for v in challenge_to_basis(x) {
        dst.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
    }
}

fn statement_binding_bytes(dst: &mut Vec<u8>, s: &PrivateTransferStatement) {
    dst.extend_from_slice(&s.asset.to_be_bytes());
    dst.push(s.mode.tag_byte());
    dst.extend_from_slice(&s.delta_amount.to_be_bytes());
    match &s.bound_account {
        Some(acct) => {
            dst.push(1);
            dst.extend_from_slice(acct);
        }
        None => {
            dst.push(0);
            dst.extend_from_slice(&[0u8; 33]);
        }
    }
    dst.extend_from_slice(&s.merkle_root);
    for d in &s.nullifiers {
        dst.extend_from_slice(d);
    }
    for d in &s.new_commitments {
        dst.extend_from_slice(d);
    }
}

/// Canonical aggregate binding digest:
/// `SHA256("MCL1-STARK-v3-AGG-BIND" || network || N || statements ||
/// commitment_caps || alphas || zetas || fri_betas ||
/// recomposed_quotients)`, with every field canonically encoded
/// (network tag byte, `N` as `u32` big-endian, statements in wire
/// order, per-inner trace / quotient / random / FRI commit caps,
/// `alpha`, `zeta`, every FRI round `beta`, and the recomposed
/// quotient, all as big-endian canonical BabyBear words).
pub fn compute_aggregate_binding_digest(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<[u8; 32], LedgerError> {
    if statements.len() != inners.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-BIND");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(statements.len() as u32).to_be_bytes());
    for s in statements {
        statement_binding_bytes(&mut pre, s);
    }
    for inner in inners {
        let wit = &inner.fri.witness;
        push_digest_bytes(&mut pre, &wit.trace_cap);
        push_digest_bytes(&mut pre, &wit.quotient_cap);
        push_digest_bytes(&mut pre, &wit.random_cap);
        pre.extend_from_slice(&(wit.fri_commit_caps.len() as u32).to_be_bytes());
        for cap in &wit.fri_commit_caps {
            push_digest_bytes(&mut pre, cap);
        }
        push_challenge_bytes(&mut pre, &wit.alpha);
        push_challenge_bytes(&mut pre, &wit.zeta);
        pre.extend_from_slice(&(inner.fri.fri_betas.len() as u32).to_be_bytes());
        for beta in &inner.fri.fri_betas {
            push_challenge_bytes(&mut pre, beta);
        }
        push_challenge_bytes(&mut pre, &wit.recomposed_quotient);
    }
    Ok(sha256(&pre))
}

fn check_statement_batch(
    statements: &[PrivateTransferStatement],
) -> Result<(), LedgerError> {
    if statements.is_empty() || statements.len() > MAX_RECURSIVE_AGG_BATCH {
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

fn flattened_absorb_stream(inner: &RecursiveAggregateInnerClaim) -> Vec<Val> {
    let mut flat = Vec::new();
    for step in &inner.sponge.steps {
        flat.extend_from_slice(&step.absorb_rate[..usize::from(step.num_absorbed)]);
    }
    flat
}

fn contains_window(flat: &[Val], needle: &[Val]) -> bool {
    !needle.is_empty()
        && needle.len() <= flat.len()
        && flat.windows(needle.len()).any(|w| w == needle)
}

fn vanishing_at(zeta: Challenge) -> Result<Challenge, LedgerError> {
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let base_degree =
        1usize << (EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET);
    let domain = <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
        pcs, base_degree,
    );
    Ok(domain.vanishing_poly_at_point(zeta))
}

/// Verify all five cross-component invariants for one inner claim
/// set against its verifier-supplied statement. This is the
/// anti-mix-and-match core: it runs identically at prove time (on
/// freshly extracted claims) and at verify time (on decoded claims).
///
/// 1. `sponge.alpha == ood.alpha == fri.witness.alpha`, with
///    `alpha` / `zeta` exactly equal to the squeezed output rate
///    lanes `[15, 14, 13, 12, 11]` of the first two pinned sponge
///    steps, and the whole sponge transcript re-executed natively.
/// 2. `sponge.zeta == fri.witness.zeta` and
///    `ood.z_h == Z_H(zeta)` over the inner trace domain.
/// 3. `ood.quotient_chunks` / `ood.quotient_zps` equal the FRI
///    quotient opening's chunks / coefficients, and every
///    recomposed quotient agrees; OOD and FRI quotient claims also
///    pass their native algebraic checks.
/// 4. `build_inner_public_inputs(network, statement)` occurs
///    verbatim in the flattened absorbed rate stream.
/// 5. Every Merkle opening folds natively to its root, every root
///    is one of the inner proof's commitment caps (trace, quotient,
///    random, or FRI commit phase), every such cap occurs in the
///    absorbed stream, and the three input-tree caps are each
///    covered by a real opening. FRI fold chains are also checked
///    natively, with every round `beta` equal to `fri_betas`.
fn verify_inner_cross_binding(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner: &RecursiveAggregateInnerClaim,
) -> Result<(), LedgerError> {
    let sponge = &inner.sponge;
    let ood = &inner.ood;
    let fri = &inner.fri;
    let wit = &fri.witness;

    if wit.network != network || wit.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Invariant 1: alpha / zeta identity, pinned-rate derivation,
    // and full native sponge re-execution.
    let _ = execute_duplex_sponge_native(&sponge.steps)?;
    if sponge.alpha != ood.alpha || sponge.alpha != wit.alpha {
        return Err(LedgerError::InvalidStarkProof);
    }
    let checked: Vec<&[Val; SPONGE_RATE]> = sponge
        .steps
        .iter()
        .filter_map(|s| s.check_output_rate.as_ref())
        .collect();
    if checked.len() < 2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let alpha_from_rate = basis_to_challenge([
        checked[0][15],
        checked[0][14],
        checked[0][13],
        checked[0][12],
        checked[0][11],
    ]);
    let zeta_from_rate = basis_to_challenge([
        checked[1][15],
        checked[1][14],
        checked[1][13],
        checked[1][12],
        checked[1][11],
    ]);
    if alpha_from_rate != sponge.alpha || zeta_from_rate != sponge.zeta {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Invariant 2: zeta identity and vanishing polynomial.
    if sponge.zeta != wit.zeta {
        return Err(LedgerError::InvalidStarkProof);
    }
    if ood.z_h != vanishing_at(sponge.zeta)? {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Invariant 3: quotient identity between OOD and FRI views.
    verify_ood_claim_native(ood)?;
    verify_fri_quotient_opening_native(&fri.quotient_opening)?;
    let fri_chunks: Vec<Challenge> =
        fri.quotient_opening.steps.iter().map(|s| s.chunk).collect();
    let fri_coeffs: Vec<Challenge> =
        fri.quotient_opening.steps.iter().map(|s| s.coeff).collect();
    if ood.quotient_chunks != fri_chunks || ood.quotient_zps != fri_coeffs {
        return Err(LedgerError::InvalidStarkProof);
    }
    if fri.quotient_opening.recomposed != wit.recomposed_quotient {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Invariant 4: statement public inputs absorbed verbatim.
    let flat = flattened_absorb_stream(inner);
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    if !contains_window(&flat, &pi) {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Invariant 5: commitment caps absorbed, and real Merkle
    // openings rooted at those caps.
    let mut all_caps: Vec<[Val; 8]> =
        vec![wit.trace_cap, wit.quotient_cap, wit.random_cap];
    all_caps.extend(wit.fri_commit_caps.iter().copied());
    for cap in &all_caps {
        if !contains_window(&flat, cap) {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    let cap_set: HashSet<[Val; 8]> = all_caps.iter().copied().collect();
    let mut covered: HashSet<[Val; 8]> = HashSet::new();
    if inner.merkle_openings.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    for opening in &inner.merkle_openings {
        if opening.steps.is_empty() || opening.steps.len() > MAX_MERKLE_PATH_DEPTH {
            return Err(LedgerError::InvalidStarkProof);
        }
        if fold_truncated_merkle_path(&opening.leaf, &opening.steps) != opening.root {
            return Err(LedgerError::InvalidStarkProof);
        }
        if !cap_set.contains(&opening.root) {
            return Err(LedgerError::InvalidStarkProof);
        }
        covered.insert(opening.root);
    }
    for required in [wit.trace_cap, wit.quotient_cap, wit.random_cap] {
        if !covered.contains(&required) {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    // FRI fold chains: native fold checks, per-round beta binding,
    // arity schedule binding, and final-polynomial binding.
    if fri.query_indices.len() != wit.num_fri_queries
        || fri.fold_openings.len() != wit.num_fri_queries
        || fri.fri_betas.len() != fri.log_arities.len()
        || fri.final_poly.len() != 1
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    for opening in &fri.fold_openings {
        verify_fri_fold_opening_native(opening)?;
        if opening.rounds.len() != fri.log_arities.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        for (round, (&arity, &beta)) in opening
            .rounds
            .iter()
            .zip(fri.log_arities.iter().zip(fri.fri_betas.iter()))
        {
            let expected_arity = match round.evals.len() {
                2 => 1usize,
                8 => 3usize,
                _ => return Err(LedgerError::InvalidStarkProof),
            };
            if expected_arity != arity || round.beta != beta {
                return Err(LedgerError::InvalidStarkProof);
            }
        }
        if opening.final_value != fri.final_poly[0] {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    Ok(())
}

fn build_aggregate_fri_claim(
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<FriFoldBatchClaim, LedgerError> {
    let mut chains = Vec::new();
    let mut quotient_chunks: usize = 0;
    let mut recomposed = Challenge::ZERO;
    for inner in inners {
        for opening in &inner.fri.fold_openings {
            let mut log_arities = Vec::with_capacity(opening.rounds.len());
            for round in &opening.rounds {
                log_arities.push(match round.evals.len() {
                    2 => 1usize,
                    8 => 3usize,
                    _ => return Err(LedgerError::InvalidStarkProof),
                });
            }
            chains.push(FriFoldChainClaim {
                initial: opening.initial,
                final_value: opening.final_value,
                log_arities,
            });
        }
        quotient_chunks = quotient_chunks
            .checked_add(inner.fri.quotient_opening.steps.len())
            .ok_or(LedgerError::InvalidStarkProof)?;
        recomposed += inner.fri.quotient_opening.recomposed;
    }
    if chains.is_empty() || quotient_chunks == 0 {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(FriFoldBatchClaim {
        chains,
        quotient_chunks,
        recomposed,
    })
}

fn build_merkle_claims(
    inners: &[RecursiveAggregateInnerClaim],
) -> Vec<Poseidon2MerkleClaim> {
    inners
        .iter()
        .flat_map(|inner| inner.merkle_openings.iter())
        .map(|op| Poseidon2MerkleClaim {
            leaf: op.leaf,
            root: op.root,
            depth: op.steps.len(),
        })
        .collect()
}

fn simulate_pruned_batch(
    leaf_by_index: &BTreeMap<usize, [Val; 8]>,
    pruned: &[[Val; 8]],
    depth: usize,
    cap: [Val; 8],
) -> Option<Vec<Poseidon2MerkleOpening>> {
    let mut cur: Vec<(usize, [Val; 8])> =
        leaf_by_index.iter().map(|(&i, &d)| (i, d)).collect();
    let mut members: Vec<Vec<usize>> =
        cur.iter().map(|&(i, _)| vec![i]).collect();
    let mut steps_by_index: BTreeMap<usize, Vec<([Val; 8], bool)>> = leaf_by_index
        .keys()
        .map(|&i| (i, Vec::new()))
        .collect();
    let mut cursor = 0usize;
    for _ in 0..depth {
        let mut next: Vec<(usize, [Val; 8])> = Vec::new();
        let mut next_members: Vec<Vec<usize>> = Vec::new();
        let mut i = 0;
        while i < cur.len() {
            let parent = cur[i].0 / 2;
            let mut end = i;
            while end < cur.len() && cur[end].0 / 2 == parent {
                end += 1;
            }
            let group = &cur[i..end];
            let group_members = &members[i..end];
            let (left, right) = if group.len() == 2 {
                if group[0].0 % 2 != 0 {
                    return None;
                }
                for &leaf in &group_members[0] {
                    steps_by_index.get_mut(&leaf)?.push((group[1].1, false));
                }
                for &leaf in &group_members[1] {
                    steps_by_index.get_mut(&leaf)?.push((group[0].1, true));
                }
                (group[0].1, group[1].1)
            } else if group.len() == 1 {
                let sib = *pruned.get(cursor)?;
                cursor += 1;
                if group[0].0 % 2 == 0 {
                    for &leaf in &group_members[0] {
                        steps_by_index.get_mut(&leaf)?.push((sib, false));
                    }
                    (group[0].1, sib)
                } else {
                    for &leaf in &group_members[0] {
                        steps_by_index.get_mut(&leaf)?.push((sib, true));
                    }
                    (sib, group[0].1)
                }
            } else {
                return None;
            };
            next.push((parent, truncated_poseidon2_compress(&left, &right)));
            let mut merged = Vec::new();
            for m in group_members {
                merged.extend(m.iter().copied());
            }
            next_members.push(merged);
            i = end;
        }
        cur = next;
        members = next_members;
    }
    if cursor != pruned.len() || cur.len() != 1 || cur[0].1 != cap {
        return None;
    }
    let mut out = Vec::with_capacity(leaf_by_index.len());
    for (&idx, leaf) in leaf_by_index {
        let steps = steps_by_index.get(&idx)?.clone();
        if fold_truncated_merkle_path(leaf, &steps) != cap {
            return None;
        }
        out.push(Poseidon2MerkleOpening {
            leaf: *leaf,
            root: cap,
            steps,
        });
    }
    Some(out)
}

/// Extract one real `InnerValMmcs` Merkle opening per inner
/// commitment tree (random, trace, quotient) from a real `P3I3`
/// proof, by rebuilding full authentication paths from the pruned
/// multi-opening frontier in the proof's FRI input openings. The
/// tree depth and the batch-to-cap assignment are discovered by
/// folding candidate reconstructions to the proof's own caps, so a
/// tampered proof yields no openings.
pub fn extract_real_inner_merkle_openings(
    inner_proof_bytes: &[u8],
    query_indices: &[usize],
) -> Result<Vec<Poseidon2MerkleOpening>, LedgerError> {
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let proof = decode_inner_proof(inner_proof_bytes)?;
    let caps: [[Val; 8]; 3] = [
        proof.commitments.trace.roots()[0],
        proof.commitments.quotient_chunks.roots()[0],
        proof
            .commitments
            .random
            .as_ref()
            .ok_or(LedgerError::InvalidStarkProof)?
            .roots()[0],
    ];
    let hash = InnerFieldHash::new(default_babybear_poseidon2_24());
    let (_rand_openings, fri_proof) = &proof.opening_proof;
    let mut chosen: Vec<Poseidon2MerkleOpening> = Vec::new();
    for batch in &fri_proof.input_openings {
        if batch.opened_values.len() != query_indices.len() || query_indices.is_empty() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let (salts, pruned) = &batch.opening_proof;
        if salts.len() != query_indices.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut leaf_by_index: BTreeMap<usize, [Val; 8]> = BTreeMap::new();
        for (q, &idx) in query_indices.iter().enumerate() {
            let rows = &batch.opened_values[q];
            let salt_rows = &salts[q];
            if rows.len() != salt_rows.len() {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut input: Vec<Val> = Vec::new();
            for m in 0..rows.len() {
                input.extend(rows[m].iter().copied());
                input.extend(salt_rows[m].iter().copied());
            }
            let leaf = hash.hash_iter(input.iter().copied());
            if let Some(prev) = leaf_by_index.insert(idx, leaf) {
                if prev != leaf {
                    return Err(LedgerError::InvalidStarkProof);
                }
            }
        }
        let mut found: Option<Poseidon2MerkleOpening> = None;
        for depth in 1..=20usize {
            if found.is_some() {
                break;
            }
            for cap in caps {
                if let Some(openings) =
                    simulate_pruned_batch(&leaf_by_index, &pruned.sibling_hashes, depth, cap)
                {
                    found = openings.into_iter().next();
                    break;
                }
            }
        }
        chosen.push(found.ok_or(LedgerError::InvalidStarkProof)?);
    }
    // One real opening per input commitment tree, covering all
    // three caps exactly.
    let roots: HashSet<[Val; 8]> = chosen.iter().map(|o| o.root).collect();
    if chosen.len() != 3 || roots.len() != 3 || !caps.iter().all(|c| roots.contains(c)) {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(chosen)
}

/// Aggregate a batch of independent users' `P3I3` inner proofs into
/// one cross-bound `P3A3` proof.
///
/// Rejects Mainnet, an empty batch, a batch larger than
/// [`MAX_RECURSIVE_AGG_BATCH`], intra-batch duplicate nullifiers or
/// output commitments, and invalid statement shapes before any
/// proving. For every inner entry it extracts the sponge transcript,
/// OOD claim, FRI fold chains, and real Merkle openings (each
/// extraction fully verifies the inner proof), cross-checks all five
/// invariants, computes the single binding digest over the exact
/// claim set, and proves all four outer SHA-256-FRI sub-proofs over
/// those claims.
pub fn prove_recursive_inner_batch(
    network: LedgerNetwork,
    inner_entries: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_entries.is_empty() || inner_entries.len() > MAX_RECURSIVE_AGG_BATCH {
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
        let inner = RecursiveAggregateInnerClaim {
            sponge,
            ood,
            fri,
            merkle_openings,
        };
        verify_inner_cross_binding(network, statement, &inner)?;
        inners.push(inner);
    }

    let binding_digest = compute_aggregate_binding_digest(network, &statements, &inners)?;

    // Sponge sub-proof over every recorded transcript.
    let transcript_refs: Vec<&[crate::recursive_sponge_air::DuplexSpongeStep]> =
        inners.iter().map(|i| i.sponge.steps.as_slice()).collect();
    let sponge_proof = prove_duplex_sponge_batch(network, &transcript_refs)?;

    // OOD sub-proof over every OOD claim.
    let ood_claims: Vec<RecursiveOodClaim> =
        inners.iter().map(|i| i.ood.clone()).collect();
    let ood_proof = prove_recursive_ood_batch(network, &ood_claims)?;

    // FRI sub-proof over every fold chain and the concatenated
    // quotient recomposition (accumulating to the sum of the
    // per-inner recomposed quotients).
    let mut all_openings: Vec<FriFoldOpening> = Vec::new();
    let mut agg_steps: Vec<crate::recursive_fri_air::FriQuotientStep> = Vec::new();
    let mut agg_recomposed = Challenge::ZERO;
    for inner in &inners {
        all_openings.extend(inner.fri.fold_openings.iter().cloned());
        agg_steps.extend(inner.fri.quotient_opening.steps.iter().cloned());
        agg_recomposed += inner.fri.quotient_opening.recomposed;
    }
    let agg_quotient = FriQuotientOpening {
        steps: agg_steps,
        recomposed: agg_recomposed,
    };
    let (fri_claim, fri_proof) =
        prove_fri_fold_batch(network, &all_openings, &agg_quotient)?;
    if fri_claim != build_aggregate_fri_claim(&inners)? {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Merkle sub-proof over one real opening per inner commitment
    // tree.
    let mut all_merkle: Vec<Poseidon2MerkleOpening> = Vec::new();
    for inner in &inners {
        all_merkle.extend(inner.merkle_openings.iter().cloned());
    }
    let (merkle_claims, merkle_proof) =
        prove_poseidon2_merkle_batch(network, &all_merkle)?;
    if merkle_claims != build_merkle_claims(&inners) {
        return Err(LedgerError::InvalidStarkProof);
    }

    let proof = RecursiveAggregateProof {
        network,
        binding_digest,
        inners,
        sponge_proof,
        ood_proof,
        fri_proof,
        merkle_proof,
    };
    encode_recursive_aggregate_proof(&proof)
}

fn verify_outer(
    f: impl FnOnce() -> Result<(), LedgerError>,
) -> Result<(), LedgerError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(LedgerError::InvalidStarkProof),
    }
}

/// Fail-closed verifier for a `P3A3` aggregate proof against only
/// `(network, statements, agg_proof_bytes)`.
///
/// Rejects Mainnet, oversize proofs, bad magic or version, trailing
/// bytes, statement-count mismatch, and duplicate nullifiers or
/// commitments. It then re-verifies all five cross-component
/// invariants for every inner claim, recomputes and compares the
/// binding digest, and verifies all four outer SHA-256-FRI proofs
/// (each inside a panic barrier) against exactly the decoded claim
/// set. Any mix-and-match transplant or challenge splice therefore
/// fails with `InvalidStarkProof`.
pub fn verify_recursive_inner_batch(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    agg_proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if agg_proof_bytes.len() > MAX_RECURSIVE_AGG_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    check_statement_batch(statements)?;
    let proof = decode_recursive_aggregate_proof(agg_proof_bytes)?;
    if proof.network != network {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof.inners.len() != statements.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    for (statement, inner) in statements.iter().zip(proof.inners.iter()) {
        verify_inner_cross_binding(network, statement, inner)?;
    }
    let expected_digest =
        compute_aggregate_binding_digest(network, statements, &proof.inners)?;
    if expected_digest != proof.binding_digest {
        return Err(LedgerError::InvalidStarkProof);
    }

    // All four outer SHA-256-FRI sub-proofs, each verified inside a
    // panic barrier against exactly the cross-checked claim set.
    let transcript_refs: Vec<&[crate::recursive_sponge_air::DuplexSpongeStep]> =
        proof.inners.iter().map(|i| i.sponge.steps.as_slice()).collect();
    verify_outer(|| verify_duplex_sponge_batch(network, &transcript_refs, &proof.sponge_proof))?;

    let ood_claims: Vec<RecursiveOodClaim> =
        proof.inners.iter().map(|i| i.ood.clone()).collect();
    verify_outer(|| verify_recursive_ood_batch(network, &ood_claims, &proof.ood_proof))?;

    let fri_claim = build_aggregate_fri_claim(&proof.inners)?;
    verify_outer(|| verify_fri_fold_batch(network, &fri_claim, &proof.fri_proof))?;

    let merkle_claims = build_merkle_claims(&proof.inners);
    verify_outer(|| verify_poseidon2_merkle_batch(network, &merkle_claims, &proof.merkle_proof))?;
    Ok(())
}



