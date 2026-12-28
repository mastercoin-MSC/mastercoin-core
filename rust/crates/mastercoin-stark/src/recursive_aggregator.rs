//! Phase 2B-4 recursive STARK aggregator: cryptographically sound,
//! cross-bound `P3A3` proof format binding all four outer SHA-256-FRI
//! recursive verifier AIRs (`DuplexSpongeAir`, `RecursiveOodAir`,
//! `FriFoldAir`, `Poseidon2MerkleAir`) to exact, deterministically
//! re-derived inner `P3I3` verification witnesses.
//!
//! # Soundness Model
//!
//! Never trust prover-supplied intermediate claims (`constraints`,
//! `quotient_zps`, `sponge.steps`, `fri.fold_openings`, or unindexed
//! `merkle_openings`) on the wire. Instead, `P3A3` carries the compact
//! canonical `P3I3` inner proofs alongside the four outer SHA-256-FRI
//! sub-proofs and a single SHA-256 [`compute_aggregate_binding_digest`].
//!
//! At verify time, [`verify_recursive_inner_batch`] operates solely from
//! `(network, statements, agg_proof_bytes)` and:
//! 1. Decodes each compact `P3I3` inner proof (canonical `< BABY_BEAR_P`,
//!    bounded lengths, zero trailing bytes) and pins exact inner geometry:
//!    `degree_bits == 10`, `quotient_chunks == 8`, `num_fri_queries == 26`,
//!    `log_arities == [3, 3, 3, 1]`, `fri_commit_caps == 4`,
//!    `final_poly.len() == 1`, and `InnerValMmcs` tree depth `15`.
//! 2. Deterministically re-derives every view of every inner proof from
//!    `(network, statement, inner_proof_bytes)` inside panic barriers:
//!    - Exact `p3-uni-stark = "=0.8.0"` + `HidingFriPcs` `DuplexChallenger`
//!      transcript (`StarkShape` -> `pi` + `trace_cap` -> `alpha` ->
//!      `quotient_cap` + `random_cap` + `ood_pow_witness` -> `zeta` ->
//!      `claimed_openings` -> `pcs_alpha` -> `commit_rounds` ->
//!      `fri_betas` -> `query_phase` + 16-bit `query_pow_witness` ->
//!      `query_indices`).
//!    - Exact `BatchTransferAir` OOD constraint evaluation at `zeta`
//!      (all 448 residuals) and exact `quotient_zps` recomputed from
//!      `quotient_chunks_domains` at `zeta`.
//!    - Exact `open_inputs` reduced openings, commit-phase Merkle checks,
//!      and 26 × 4 FRI fold chains bound to `query_indices` (`points` and
//!      `position`) and `fri_betas`.
//!    - Exact positional depth-15 `InnerValMmcs` Merkle openings for
//!      `(trace_cap, quotient_cap, random_cap)` whose `leaf_index` equals
//!      the exact sponge-derived query index.
//! 3. Re-checks all strict cross-component invariants via
//!    [`verify_inner_cross_binding`] and verifies `binding_digest`.
//! 4. Verifies all four outer SHA-256-FRI STARK proofs (`sponge_proof`,
//!    `ood_proof`, `fri_proof`, `merkle_proof`) against the exact
//!    deterministically derived claims (using hardened `FriFoldAir` with
//!    pinned `(beta, points, position, siblings, quotient_steps)` and
//!    hardened `Poseidon2MerkleAir` with pinned positional `MP_IS_RIGHT`).

use std::collections::{BTreeMap, HashSet};

use crate::batch_air::BatchTransferAir;
use crate::config::{Challenge, Val};
use crate::digest::StarkDigest;
use crate::ext5_air::{basis_to_challenge, challenge_to_basis};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{inner_verifier_config, InnerChallenger, InnerFieldHash, InnerPcs};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, BATCH_FRI_LOG_BLOWUP, BATCH_FRI_NUM_QUERIES,
    EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES, ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2_merkle_air::{
    fold_truncated_merkle_path, prove_poseidon2_merkle_batch, truncated_poseidon2_compress,
    verify_poseidon2_merkle_batch, Poseidon2MerkleClaim, Poseidon2MerkleOpening,
};
use crate::public_inputs::validate_statement_shape;
use crate::recursive_fri_air::{
    extract_real_inner_fri_fold_chains, prove_fri_fold_batch, verify_fri_fold_batch,
    verify_fri_fold_opening_native, verify_fri_quotient_opening_native, FriFoldBatchClaim,
    FriFoldChainClaim, FriFoldExtraction, FriFoldOpening, FriFoldRoundClaim, FriQuotientOpening,
    FriQuotientStep,
};
use crate::recursive_ood_air::{
    extract_inner_ood_claim, prove_recursive_ood_batch, verify_ood_claim_native,
    verify_recursive_ood_batch, RecursiveOodClaim,
};
use crate::recursive_sponge_air::{
    execute_duplex_sponge_native, prove_duplex_sponge_batch, record_inner_proof_sponge_transcript,
    verify_duplex_sponge_batch, DuplexSpongeTranscript, SPONGE_RATE,
};
use crate::sha256::sha256;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, EMPTY_LEAF, MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_baby_bear::default_babybear_poseidon2_24;
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_symmetric::CryptographicHasher;
use p3_uni_stark::{get_log_num_quotient_chunks_for_domain, StarkGenericConfig};

/// 4-byte magic prefix for compact canonical v3 aggregate proofs.
/// Strictly domain-separated from `P3I3` (inner), `P3B2` (batch),
/// and the v1 bincode proofs.
pub const AGG_PROOF_MAGIC: [u8; 4] = *b"P3A3";

/// Codec version byte stored after [`AGG_PROOF_MAGIC`].
/// Version 2 replaces unverified wire claim structs with compact
/// canonical `P3I3` inner proofs so the verifier deterministically
/// re-derives every OOD, transcript, FRI, and positional Merkle claim.
pub const AGG_PROOF_VERSION: u8 = 2;

/// Maximum number of independent inner proofs folded into one
/// `P3A3` aggregate.
pub const MAX_RECURSIVE_AGG_BATCH: usize = 16;

/// Maximum serialized byte length for a compact `P3A3` aggregate proof.
pub const MAX_RECURSIVE_AGG_PROOF_BYTES: usize = 8_388_608;

/// Frozen inner `P3I3` quotient chunk count (`log_q = 2` + `is_zk = 1` => 8).
pub const EXPECTED_INNER_QUOTIENT_CHUNKS: usize = 8;

/// Frozen inner `P3I3` FRI folding arity schedule (`2^15 -> 2^12 -> 2^9 -> 2^6 -> 2^5`).
pub const EXPECTED_INNER_FRI_LOG_ARITIES: [usize; 4] = [3, 3, 3, 1];

/// Frozen inner `P3I3` `InnerValMmcs` Merkle tree depth (`degree_bits 10 + log_blowup 5 = 15`).
pub const EXPECTED_INNER_MERKLE_DEPTH: usize =
    EXPECTED_INNER_PROOF_DEGREE_BITS + BATCH_FRI_LOG_BLOWUP;

/// Cross-bound claim set deterministically derived from one verified
/// `P3I3` inner proof (never deserialized untrusted from the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveAggregateInnerClaim {
    pub sponge: DuplexSpongeTranscript,
    pub ood: RecursiveOodClaim,
    pub fri: FriFoldExtraction,
    pub merkle_openings: Vec<Poseidon2MerkleOpening>,
}

/// One cross-bound recursive aggregate proof: a single binding
/// digest, the compact canonical `P3I3` inner proofs (from which all
/// verification claims are deterministically re-derived), and the
/// four outer SHA-256-FRI sub-proofs over those exact derived claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveAggregateProof {
    pub network: LedgerNetwork,
    pub binding_digest: [u8; 32],
    pub inner_proofs: Vec<Vec<u8>>,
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
    fn read_bytes(&mut self, max: usize) -> Result<Vec<u8>, LedgerError> {
        let n = self.read_u32()?;
        if n == 0 || n > max {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(self.take(n)?.to_vec())
    }
}

/// Encode a [`RecursiveAggregateProof`] into compact canonical `P3A3` v2 bytes.
pub fn encode_recursive_aggregate_proof(
    proof: &RecursiveAggregateProof,
) -> Result<Vec<u8>, LedgerError> {
    if proof.inner_proofs.is_empty() || proof.inner_proofs.len() > MAX_RECURSIVE_AGG_BATCH {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut w = Writer {
        buf: Vec::with_capacity(65_536),
    };
    w.buf.extend_from_slice(&AGG_PROOF_MAGIC);
    w.push_u8(AGG_PROOF_VERSION);
    w.push_u8(proof.network.tag_byte());
    w.buf.extend_from_slice(&proof.binding_digest);
    w.push_u32(proof.inner_proofs.len())?;
    for inner in &proof.inner_proofs {
        if inner.is_empty() || inner.len() > MAX_INNER_STARK_PROOF_BYTES {
            return Err(LedgerError::InvalidStarkProof);
        }
        w.push_bytes(inner)?;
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

/// Decode compact canonical `P3A3` v2 bytes, failing closed on oversize,
/// bad magic or version, out-of-bound lengths, truncation, or trailing bytes.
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
    let network =
        LedgerNetwork::from_tag_byte(r.read_u8()?).ok_or(LedgerError::InvalidStarkProof)?;
    let mut binding_digest = [0u8; 32];
    binding_digest.copy_from_slice(r.take(32)?);
    let n_inners = r.read_u32()?;
    if n_inners == 0 || n_inners > MAX_RECURSIVE_AGG_BATCH {
        return Err(LedgerError::InvalidStarkProof);
    }
    // Pre-allocation budget check: each inner proof has at least a 4-byte length + 4-byte magic.
    if n_inners.saturating_mul(8) > r.remaining() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut inner_proofs = Vec::with_capacity(n_inners);
    for _ in 0..n_inners {
        inner_proofs.push(r.read_bytes(MAX_INNER_STARK_PROOF_BYTES)?);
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
        inner_proofs,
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
/// `SHA256("MCL1-STARK-v3-AGG-BIND-v2" || network || N || statements ||
/// commitment_caps || alphas || zetas || pcs_alphas || fri_betas ||
/// query_indices || recomposed_quotients || merkle_openings)`.
pub fn compute_aggregate_binding_digest(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<[u8; 32], LedgerError> {
    if statements.len() != inners.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-BIND-v2");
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
        push_challenge_bytes(&mut pre, &inner.fri.pcs_alpha);
        pre.extend_from_slice(&(inner.fri.fri_betas.len() as u32).to_be_bytes());
        for beta in &inner.fri.fri_betas {
            push_challenge_bytes(&mut pre, beta);
        }
        pre.extend_from_slice(&(inner.fri.query_indices.len() as u32).to_be_bytes());
        for &idx in &inner.fri.query_indices {
            pre.extend_from_slice(&(idx as u32).to_be_bytes());
        }
        push_challenge_bytes(&mut pre, &wit.recomposed_quotient);
        pre.extend_from_slice(&(inner.merkle_openings.len() as u32).to_be_bytes());
        for op in &inner.merkle_openings {
            let leaf_index = op.leaf_index().ok_or(LedgerError::InvalidStarkProof)?;
            pre.extend_from_slice(&(op.steps.len() as u32).to_be_bytes());
            pre.extend_from_slice(&leaf_index.to_be_bytes());
            push_digest_bytes(&mut pre, &op.leaf);
            push_digest_bytes(&mut pre, &op.root);
        }
    }
    Ok(sha256(&pre))
}

fn check_statement_batch(statements: &[PrivateTransferStatement]) -> Result<(), LedgerError> {
    if statements.is_empty() || statements.len() > MAX_RECURSIVE_AGG_BATCH {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut seen_roots: HashSet<[u8; 32]> =
        HashSet::with_capacity(mastercoin_ledger_core::MAX_BATCH_ROOTS);
    let mut seen_nfs: HashSet<[u8; 32]> = HashSet::with_capacity(statements.len() * 2);
    let mut seen_cms: HashSet<[u8; 32]> = HashSet::with_capacity(statements.len() * 2);
    for stmt in statements {
        validate_statement_shape(stmt)?;
        StarkDigest::from_bytes(&stmt.merkle_root)?;
        seen_roots.insert(stmt.merkle_root);
        if seen_roots.len() > mastercoin_ledger_core::MAX_BATCH_ROOTS {
            return Err(LedgerError::InvalidPrivateStatement);
        }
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

fn flattened_absorb_prefix(steps: &[crate::recursive_sponge_air::DuplexSpongeStep]) -> Vec<Val> {
    let mut flat = Vec::new();
    for step in steps {
        flat.extend_from_slice(&step.absorb_rate[..usize::from(step.num_absorbed)]);
    }
    flat
}

fn contains_window(flat: &[Val], needle: &[Val]) -> bool {
    !needle.is_empty()
        && needle.len() <= flat.len()
        && flat.windows(needle.len()).any(|w| w == needle)
}

fn reverse_bits_len(x: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - len)
    }
}

fn expected_reversed_points(start: Val, log_arity: usize, arity: usize) -> Vec<Val> {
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

fn vanishing_at(zeta: Challenge) -> Result<Challenge, LedgerError> {
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let base_degree = 1usize << (EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET);
    let domain = <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
        pcs,
        base_degree,
    );
    Ok(domain.vanishing_poly_at_point(zeta))
}

/// Recompute the exact 8 Lagrange selector weights `quotient_zps` at `zeta`
/// for `BatchTransferAir` (`N = 1`, `degree_bits = 10`, `is_zk = 1`).
fn expected_quotient_zps(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    zeta: Challenge,
) -> Result<Vec<Challenge>, LedgerError> {
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let base_degree_bits = EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << EXPECTED_INNER_PROOF_DEGREE_BITS;
    let trace_domain = <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
        pcs,
        ext_degree,
    );
    let init_trace_domain =
        <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, base_degree);
    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let log_num_quotient_chunks = get_log_num_quotient_chunks_for_domain::<Val, _>(
        &air,
        layout,
        init_trace_domain,
        config.is_zk(),
    );
    let num_quotient_chunks = 1usize << (log_num_quotient_chunks + config.is_zk());
    if num_quotient_chunks != EXPECTED_INNER_QUOTIENT_CHUNKS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let quotient_domain_size = ext_degree << log_num_quotient_chunks;
    let quotient_domain = trace_domain
        .try_create_disjoint_domain(quotient_domain_size)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let quotient_chunks_domains = quotient_domain.split_domains(num_quotient_chunks);

    let mut zps = Vec::with_capacity(num_quotient_chunks);
    for (i, domain) in quotient_chunks_domains.iter().enumerate() {
        let mut prod = Challenge::ONE;
        for (j, other) in quotient_chunks_domains.iter().enumerate() {
            if j != i {
                let denom = other
                    .vanishing_poly_at_point(domain.first_point())
                    .try_inverse()
                    .ok_or(LedgerError::InvalidStarkProof)?;
                prod *= other.vanishing_poly_at_point(zeta) * denom;
            }
        }
        zps.push(prod);
    }
    Ok(zps)
}

/// Verify ALL strict cross-component and cryptographic security
/// invariants for one inner claim set against its verifier-supplied
/// statement:
///
/// 1. Frozen inner security geometry: `degree_bits == 10`,
///    `quotient_chunks == 8`, `num_fri_queries == 26`,
///    `log_arities == [3, 3, 3, 1]`, `fri_commit_caps == 4`,
///    `final_poly.len() == 1`.
/// 2. Sponge transcript phase ordering & exact challenge binding:
///    - Full native `DuplexChallenger` re-execution succeeds.
///    - `alpha` and `zeta` match the exact first two pinned squeezed
///      output rates `[15, 14, 13, 12, 11]` and agree across sponge,
///      OOD, and FRI views.
///    - `pi = build_inner_public_inputs(network, statement)` and
///      `trace_cap` are absorbed strictly **before** the `alpha` squeeze.
///    - `quotient_cap` and `random_cap` are absorbed strictly **after**
///      the `alpha` squeeze and **before** the `zeta` squeeze.
///    - All `fri_commit_caps` are absorbed strictly **after** the `zeta`
///      squeeze.
/// 3. Exact OOD quotient recomposition: `ood.z_h == Z_H(zeta)`,
///    `ood.quotient_zps == expected_quotient_zps(zeta)` (length 8),
///    exact identity with `fri.quotient_opening`, and native OOD + FRI
///    quotient checks pass.
/// 4. Exact positional depth-15 `InnerValMmcs` Merkle openings:
///    3 openings covering `{trace_cap, quotient_cap, random_cap}`, each
///    strictly at depth `15` (`EXPECTED_INNER_MERKLE_DEPTH`), each
///    folding to its cap, and each having positional `leaf_index` equal
///    to the exact first sorted `query_index` in `fri.query_indices`.
/// 5. Exact FRI fold chain geometry bound to `fri.query_indices`:
///    every one of the 26 queries verifies natively, uses exact
///    `fri_betas`, exact `log_arities == [3, 3, 3, 1]`, exact `position`
///    and coset `points` derived from `query_indices[q]`, and folds to
///    `final_poly[0]`.
///
/// SECURITY BOUNDARY NOTE (Phase 2B-2/3 prototype):
/// This function checks internal consistency of extracted recursive witness
/// components, including exact `ood.constraints.len() == 448` and final
/// checked sponge step. It does **NOT** evaluate `BatchTransferAir`
/// constraints in-circuit or authenticate all 26x7 MMCS openings on its own —
/// full soundness of [`verify_recursive_inner_batch`] currently relies on
/// native `p3_uni_stark::verify` inside `derive_and_verify_inner_claim`.
pub fn verify_inner_cross_binding(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner: &RecursiveAggregateInnerClaim,
) -> Result<(), LedgerError> {
    const EXPECTED_BATCH_AIR_CONSTRAINTS: usize = 448;
    let sponge = &inner.sponge;
    let ood = &inner.ood;
    let fri = &inner.fri;
    let wit = &fri.witness;

    // 1. Frozen inner security parameters.
    if wit.network != network
        || wit.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS
        || wit.num_fri_queries != BATCH_FRI_NUM_QUERIES
        || wit.fri_commit_caps.len() != EXPECTED_INNER_FRI_LOG_ARITIES.len()
        || ood.constraints.len() != EXPECTED_BATCH_AIR_CONSTRAINTS
        || ood.quotient_chunks.len() != EXPECTED_INNER_QUOTIENT_CHUNKS
        || ood.quotient_zps.len() != EXPECTED_INNER_QUOTIENT_CHUNKS
        || fri.log_arities != EXPECTED_INNER_FRI_LOG_ARITIES
        || fri.fri_betas.len() != EXPECTED_INNER_FRI_LOG_ARITIES.len()
        || fri.query_indices.len() != BATCH_FRI_NUM_QUERIES
        || fri.fold_openings.len() != BATCH_FRI_NUM_QUERIES
        || fri.final_poly.len() != 1
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    // 2. Full native sponge re-execution + phase-ordered transcript binding.
    let _ = execute_duplex_sponge_native(&sponge.steps)?;
    if sponge.alpha != ood.alpha || sponge.alpha != wit.alpha {
        return Err(LedgerError::InvalidStarkProof);
    }
    let checked_indices: Vec<(usize, &[Val; SPONGE_RATE])> = sponge
        .steps
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.check_output_rate.as_ref().map(|r| (i, r)))
        .collect();
    if checked_indices.len() < 3 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let (alpha_idx, alpha_rate) = checked_indices[0];
    let (zeta_idx, zeta_rate) = checked_indices[1];
    let (last_checked_idx, _) = *checked_indices.last().ok_or(LedgerError::InvalidStarkProof)?;
    if alpha_idx >= zeta_idx || last_checked_idx + 1 != sponge.steps.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let alpha_from_rate = basis_to_challenge([
        alpha_rate[15],
        alpha_rate[14],
        alpha_rate[13],
        alpha_rate[12],
        alpha_rate[11],
    ]);
    let zeta_from_rate = basis_to_challenge([
        zeta_rate[15],
        zeta_rate[14],
        zeta_rate[13],
        zeta_rate[12],
        zeta_rate[11],
    ]);
    if alpha_from_rate != sponge.alpha || zeta_from_rate != sponge.zeta {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Phase ordering:
    // - `pi` and `trace_cap` MUST be absorbed in `steps[..=alpha_idx]` (before alpha squeeze).
    // - `quotient_cap` and `random_cap` MUST be absorbed in `steps[alpha_idx + 1..=zeta_idx]`
    //   (after alpha squeeze, before zeta squeeze).
    // - Every `fri_commit_cap` MUST be absorbed in `steps[zeta_idx + 1..]` (after zeta squeeze).
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let pre_alpha = flattened_absorb_prefix(&sponge.steps[..=alpha_idx]);
    if !contains_window(&pre_alpha, &pi) || !contains_window(&pre_alpha, &wit.trace_cap) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let alpha_to_zeta = flattened_absorb_prefix(&sponge.steps[alpha_idx + 1..=zeta_idx]);
    if !contains_window(&alpha_to_zeta, &wit.quotient_cap)
        || !contains_window(&alpha_to_zeta, &wit.random_cap)
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    let post_zeta = flattened_absorb_prefix(&sponge.steps[zeta_idx + 1..]);
    for cap in &wit.fri_commit_caps {
        if !contains_window(&post_zeta, cap) {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    // 3. Exact zeta, vanishing polynomial, and recomputed Lagrange `quotient_zps`.
    if sponge.zeta != wit.zeta {
        return Err(LedgerError::InvalidStarkProof);
    }
    if ood.z_h != vanishing_at(sponge.zeta)? {
        return Err(LedgerError::InvalidStarkProof);
    }
    let exp_zps = expected_quotient_zps(network, statement, sponge.zeta)?;
    if ood.quotient_zps != exp_zps {
        return Err(LedgerError::InvalidStarkProof);
    }
    verify_ood_claim_native(ood)?;
    verify_fri_quotient_opening_native(&fri.quotient_opening)?;
    let fri_chunks: Vec<Challenge> = fri.quotient_opening.steps.iter().map(|s| s.chunk).collect();
    let fri_coeffs: Vec<Challenge> = fri.quotient_opening.steps.iter().map(|s| s.coeff).collect();
    if ood.quotient_chunks != fri_chunks || ood.quotient_zps != fri_coeffs {
        return Err(LedgerError::InvalidStarkProof);
    }
    if fri.quotient_opening.recomposed != wit.recomposed_quotient {
        return Err(LedgerError::InvalidStarkProof);
    }

    // 4. Exact positional depth-15 Merkle openings bound to `fri.query_indices`.
    let expected_query_index = *fri
        .query_indices
        .iter()
        .min()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let expected_query_index_u32 =
        u32::try_from(expected_query_index).map_err(|_| LedgerError::InvalidStarkProof)?;
    let required_caps: HashSet<[Val; 8]> =
        [wit.trace_cap, wit.quotient_cap, wit.random_cap].into_iter().collect();
    if inner.merkle_openings.len() != 3 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut covered: HashSet<[Val; 8]> = HashSet::with_capacity(3);
    for opening in &inner.merkle_openings {
        if opening.steps.len() != EXPECTED_INNER_MERKLE_DEPTH {
            return Err(LedgerError::InvalidStarkProof);
        }
        if opening.leaf_index() != Some(expected_query_index_u32) {
            return Err(LedgerError::InvalidStarkProof);
        }
        if fold_truncated_merkle_path(&opening.leaf, &opening.steps) != opening.root {
            return Err(LedgerError::InvalidStarkProof);
        }
        if !required_caps.contains(&opening.root) {
            return Err(LedgerError::InvalidStarkProof);
        }
        covered.insert(opening.root);
    }
    if covered.len() != 3 {
        return Err(LedgerError::InvalidStarkProof);
    }

    // 5. Exact FRI fold chains bound to `query_indices`, `points`, `position`, and `fri_betas`.
    let max_domain_size = 1usize << EXPECTED_INNER_MERKLE_DEPTH;
    for (&query_idx, opening) in fri.query_indices.iter().zip(fri.fold_openings.iter()) {
        if query_idx >= max_domain_size {
            return Err(LedgerError::InvalidStarkProof);
        }
        verify_fri_fold_opening_native(opening)?;
        if opening.rounds.len() != EXPECTED_INNER_FRI_LOG_ARITIES.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut domain_index = query_idx;
        let mut log_current = EXPECTED_INNER_MERKLE_DEPTH;
        for (round, (&log_arity, &beta)) in opening
            .rounds
            .iter()
            .zip(EXPECTED_INNER_FRI_LOG_ARITIES.iter().zip(fri.fri_betas.iter()))
        {
            let arity = 1usize << log_arity;
            if round.evals.len() != arity || round.beta != beta {
                return Err(LedgerError::InvalidStarkProof);
            }
            let expected_pos = domain_index % arity;
            if round.position != expected_pos {
                return Err(LedgerError::InvalidStarkProof);
            }
            let parent_index = domain_index >> log_arity;
            let log_folded = log_current - log_arity;
            let subgroup_start = Val::two_adic_generator(log_folded + log_arity)
                .exp_u64(reverse_bits_len(parent_index, log_folded) as u64);
            let expected_pts = expected_reversed_points(subgroup_start, log_arity, arity);
            if round.points != expected_pts {
                return Err(LedgerError::InvalidStarkProof);
            }
            domain_index = parent_index;
            log_current = log_folded;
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
    let mut quotient_steps: Vec<FriQuotientStep> = Vec::new();
    let mut recomposed = Challenge::ZERO;
    for inner in inners {
        for opening in &inner.fri.fold_openings {
            let mut rounds = Vec::with_capacity(opening.rounds.len());
            for round in &opening.rounds {
                let log_arity = match round.evals.len() {
                    2 => 1usize,
                    8 => 3usize,
                    _ => return Err(LedgerError::InvalidStarkProof),
                };
                let mut siblings = Vec::with_capacity(round.evals.len() - 1);
                for (slot, &eval) in round.evals.iter().enumerate() {
                    if slot != round.position {
                        siblings.push(eval);
                    }
                }
                rounds.push(FriFoldRoundClaim {
                    log_arity,
                    beta: round.beta,
                    points: round.points.clone(),
                    position: round.position,
                    siblings,
                });
            }
            chains.push(FriFoldChainClaim {
                initial: opening.initial,
                final_value: opening.final_value,
                rounds,
            });
        }
        quotient_steps.extend(inner.fri.quotient_opening.steps.iter().cloned());
        recomposed += inner.fri.quotient_opening.recomposed;
    }
    if chains.is_empty() || quotient_steps.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(FriFoldBatchClaim {
        chains,
        quotient_steps,
        recomposed,
    })
}

fn build_merkle_claims(
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<Vec<Poseidon2MerkleClaim>, LedgerError> {
    inners
        .iter()
        .flat_map(|inner| inner.merkle_openings.iter())
        .map(|op| {
            let leaf_index = op.leaf_index().ok_or(LedgerError::InvalidStarkProof)?;
            Ok(Poseidon2MerkleClaim {
                leaf: op.leaf,
                root: op.root,
                depth: op.steps.len(),
                leaf_index,
            })
        })
        .collect()
}

fn simulate_pruned_batch(
    leaf_by_index: &BTreeMap<usize, [Val; 8]>,
    pruned: &[[Val; 8]],
    depth: usize,
    cap: [Val; 8],
) -> Option<Vec<Poseidon2MerkleOpening>> {
    let mut cur: Vec<(usize, [Val; 8])> = leaf_by_index.iter().map(|(&i, &d)| (i, d)).collect();
    let mut members: Vec<Vec<usize>> = cur.iter().map(|&(i, _)| vec![i]).collect();
    let mut steps_by_index: BTreeMap<usize, Vec<([Val; 8], bool)>> =
        leaf_by_index.keys().map(|&i| (i, Vec::new())).collect();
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
        let op = Poseidon2MerkleOpening {
            leaf: *leaf,
            root: cap,
            steps,
        };
        if op.leaf_index() != u32::try_from(idx).ok() {
            return None;
        }
        out.push(op);
    }
    Some(out)
}

/// Extract one real positional depth-15 `InnerValMmcs` Merkle opening
/// per inner commitment tree (random, trace, quotient) from a real
/// `P3I3` proof, pinned to exact tree depth [`EXPECTED_INNER_MERKLE_DEPTH`]
/// (`15`) and exact positional `leaf_index == min(query_indices)`.
pub fn extract_real_inner_merkle_openings(
    inner_proof_bytes: &[u8],
    query_indices: &[usize],
) -> Result<Vec<Poseidon2MerkleOpening>, LedgerError> {
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    if query_indices.len() != BATCH_FRI_NUM_QUERIES {
        return Err(LedgerError::InvalidStarkProof);
    }
    let proof = decode_inner_proof(inner_proof_bytes)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }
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
    if fri_proof.input_openings.len() != 3 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let expected_idx = *query_indices
        .iter()
        .min()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let expected_idx_u32 =
        u32::try_from(expected_idx).map_err(|_| LedgerError::InvalidStarkProof)?;

    let mut chosen: Vec<Poseidon2MerkleOpening> = Vec::with_capacity(3);
    for batch in &fri_proof.input_openings {
        if batch.opened_values.len() != query_indices.len() {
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
        // Pin strictly to EXPECTED_INNER_MERKLE_DEPTH (15) — never accept arbitrary depths.
        let mut found: Option<Poseidon2MerkleOpening> = None;
        for cap in caps {
            if let Some(openings) = simulate_pruned_batch(
                &leaf_by_index,
                &pruned.sibling_hashes,
                EXPECTED_INNER_MERKLE_DEPTH,
                cap,
            ) {
                if let Some(first) = openings.into_iter().next() {
                    if first.leaf_index() == Some(expected_idx_u32) {
                        found = Some(first);
                        break;
                    }
                }
            }
        }
        chosen.push(found.ok_or(LedgerError::InvalidStarkProof)?);
    }
    let roots: HashSet<[Val; 8]> = chosen.iter().map(|o| o.root).collect();
    if chosen.len() != 3 || roots.len() != 3 || !caps.iter().all(|c| roots.contains(c)) {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(chosen)
}

/// Deterministically derive and verify every cryptographic view of one
/// `P3I3` inner proof against its verifier-supplied statement inside a
/// panic barrier. Both prover and verifier call this exact function.
fn derive_and_verify_inner_claim(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<RecursiveAggregateInnerClaim, LedgerError> {
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let sponge = record_inner_proof_sponge_transcript(network, statement, inner_proof_bytes)?;
    let ood = extract_inner_ood_claim(network, statement, inner_proof_bytes)?;
    let fri = extract_real_inner_fri_fold_chains(network, statement, inner_proof_bytes)?;
    let merkle_openings = extract_real_inner_merkle_openings(inner_proof_bytes, &fri.query_indices)?;
    let inner = RecursiveAggregateInnerClaim {
        sponge,
        ood,
        fri,
        merkle_openings,
    };
    verify_inner_cross_binding(network, statement, &inner)?;
    Ok(inner)
}

/// Aggregate a batch of independent users' `P3I3` inner proofs into
/// one cryptographically sound, cross-bound `P3A3` v2 proof.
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

    let mut inners: Vec<RecursiveAggregateInnerClaim> = Vec::with_capacity(inner_entries.len());
    let mut inner_proofs: Vec<Vec<u8>> = Vec::with_capacity(inner_entries.len());
    for (statement, inner_proof_bytes) in inner_entries {
        let inner = verify_outer(|| {
            derive_and_verify_inner_claim(network, statement, inner_proof_bytes)
        })?;
        inners.push(inner);
        inner_proofs.push(inner_proof_bytes.clone());
    }

    let binding_digest = compute_aggregate_binding_digest(network, &statements, &inners)?;

    // 1. Sponge sub-proof over every recorded DuplexChallenger transcript.
    let transcript_refs: Vec<&[crate::recursive_sponge_air::DuplexSpongeStep]> =
        inners.iter().map(|i| i.sponge.steps.as_slice()).collect();
    let sponge_proof = prove_duplex_sponge_batch(network, &transcript_refs)?;

    // 2. OOD sub-proof over every exact BatchTransferAir OOD claim.
    let ood_claims: Vec<RecursiveOodClaim> = inners.iter().map(|i| i.ood.clone()).collect();
    let ood_proof = prove_recursive_ood_batch(network, &ood_claims)?;

    // 3. Hardened FRI sub-proof over all 26 * N query fold chains & concatenated
    //    quotient steps (with beta, points, position, siblings, and chunks/coeffs
    //    all pinned via periodic columns).
    let mut all_openings: Vec<FriFoldOpening> = Vec::new();
    let mut agg_steps: Vec<FriQuotientStep> = Vec::new();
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
    let (fri_claim, fri_proof) = prove_fri_fold_batch(network, &all_openings, &agg_quotient)?;
    if fri_claim != build_aggregate_fri_claim(&inners)? {
        return Err(LedgerError::InvalidStarkProof);
    }

    // 4. Hardened positional Merkle sub-proof over depth-15 InnerValMmcs openings.
    let mut all_merkle: Vec<Poseidon2MerkleOpening> = Vec::new();
    for inner in &inners {
        all_merkle.extend(inner.merkle_openings.iter().cloned());
    }
    let (merkle_claims, merkle_proof) = prove_poseidon2_merkle_batch(network, &all_merkle)?;
    if merkle_claims != build_merkle_claims(&inners)? {
        return Err(LedgerError::InvalidStarkProof);
    }

    let proof = RecursiveAggregateProof {
        network,
        binding_digest,
        inner_proofs,
        sponge_proof,
        ood_proof,
        fri_proof,
        merkle_proof,
    };
    encode_recursive_aggregate_proof(&proof)
}

fn verify_outer<T>(f: impl FnOnce() -> Result<T, LedgerError>) -> Result<T, LedgerError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(LedgerError::InvalidStarkProof),
    }
}

/// Fail-closed verifier for a `P3A3` v2 aggregate proof against only
/// `(network, statements, agg_proof_bytes)`.
///
/// Deterministically re-derives every OOD, Fiat-Shamir transcript, FRI,
/// and positional Merkle claim from `(network, statements[i], inner_proofs[i])`,
/// enforces all strict cross-component and cryptographic invariants, checks
/// `binding_digest`, and verifies all four outer SHA-256-FRI sub-proofs
/// inside panic barriers.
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
    if proof.inner_proofs.len() != statements.len() {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Deterministically re-derive and verify every inner proof & claim set
    // (full Plonky3 verification + exact transcript/OOD/FRI/Merkle extraction).
    let mut inners: Vec<RecursiveAggregateInnerClaim> = Vec::with_capacity(statements.len());
    for (statement, inner_proof_bytes) in statements.iter().zip(proof.inner_proofs.iter()) {
        let inner = verify_outer(|| {
            derive_and_verify_inner_claim(network, statement, inner_proof_bytes)
        })?;
        inners.push(inner);
    }

    let expected_digest = compute_aggregate_binding_digest(network, statements, &inners)?;
    if expected_digest != proof.binding_digest {
        return Err(LedgerError::InvalidStarkProof);
    }

    // All four outer SHA-256-FRI sub-proofs verified inside panic barriers
    // against the exact deterministically re-derived claim sets.
    let transcript_refs: Vec<&[crate::recursive_sponge_air::DuplexSpongeStep]> =
        inners.iter().map(|i| i.sponge.steps.as_slice()).collect();
    verify_outer(|| verify_duplex_sponge_batch(network, &transcript_refs, &proof.sponge_proof))?;

    let ood_claims: Vec<RecursiveOodClaim> = inners.iter().map(|i| i.ood.clone()).collect();
    verify_outer(|| verify_recursive_ood_batch(network, &ood_claims, &proof.ood_proof))?;

    let fri_claim = build_aggregate_fri_claim(&inners)?;
    verify_outer(|| verify_fri_fold_batch(network, &fri_claim, &proof.fri_proof))?;

    let merkle_claims = build_merkle_claims(&inners)?;
    verify_outer(|| verify_poseidon2_merkle_batch(network, &merkle_claims, &proof.merkle_proof))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{BATCH_FRI_BATCH_POW_BITS, FRI_BATCH_POW_BITS};

    fn dummy_statement(idx: u32) -> PrivateTransferStatement {
        let make_digest = |tag: u8, id: u32| -> [u8; 32] {
            let mut b = [0u8; 32];
            // Keep MSB of each 4-byte LE BabyBear limb strictly < 0x78 so every limb < p.
            b[0] = (id as u8).wrapping_add(1);
            b[1] = ((id >> 8) as u8).wrapping_add(1);
            b[4] = tag;
            b
        };
        PrivateTransferStatement {
            asset: 1,
            mode: mastercoin_ledger_core::PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            merkle_root: make_digest(1, idx),
            nullifiers: [make_digest(2, idx), make_digest(3, idx)],
            new_commitments: [make_digest(4, idx), make_digest(5, idx)],
        }
    }

    #[test]
    fn fri_batch_pow_bits_nonzero_in_params() {
        assert_eq!(BATCH_FRI_BATCH_POW_BITS, 16);
        assert_eq!(FRI_BATCH_POW_BITS, 16);
    }

    #[test]
    fn check_statement_batch_enforces_max_batch_roots_cap() {
        let max_roots = mastercoin_ledger_core::MAX_BATCH_ROOTS;
        let ok_batch: Vec<PrivateTransferStatement> =
            (0..max_roots as u32).map(dummy_statement).collect();
        assert!(
            check_statement_batch(&ok_batch).is_ok(),
            "batch with exactly MAX_BATCH_ROOTS distinct roots should pass"
        );

        let too_many_roots: Vec<PrivateTransferStatement> =
            (0..=(max_roots as u32)).map(dummy_statement).collect();
        assert_eq!(
            check_statement_batch(&too_many_roots),
            Err(LedgerError::InvalidPrivateStatement),
            "batch exceeding MAX_BATCH_ROOTS distinct roots must fail closed"
        );
    }
}

