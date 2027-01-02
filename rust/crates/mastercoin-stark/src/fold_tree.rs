//! Phase P3A4 Phase 4: Multi-leaf `InnerVerifierAir` (`N in 1..=4`, capacity
//! `K = N.next_power_of_two() in {1, 2, 4}`), in-circuit binary
//! `Poseidon2BabyBear<24>` statement Merkle tree folding, and compact `P3A4`
//! wire codec (zero `inner_proofs` serialized on the wire) for `#1151`.
//!
//! # Architecture
//!
//! This module implements a **100% sound, fail-closed, zero-trust multi-leaf**
//! (`N in 1..=4`) `InnerVerifierAir` compiled into a single outer SHA-256-FRI
//! Plonky3 STARK proof (`magic = b"P3A4"`, `PROTOCOL_DOMAIN_V4_FOLD =
//! b"MCL1-STARK-v4-FOLD"`, constant 14-word public inputs, **zero**
//! `inner_proofs` on the wire, **zero** calls to `p3_uni_stark::verify` on any
//! inner proof at verify time):
//!
//! Each power-of-two capacity `K = N.next_power_of_two() in {1, 2, 4}` stacks
//! `K` 16,384-row slots vertically (`trace_height = K * 16,384`, ZK
//! `degree_bits = 14 + log2(K) + ZK_DEGREE_BITS_OFFSET`). The real-vs-padded
//! slot schedule is **100% verifier-controlled** via `periodic_columns()`
//! derived solely from `(network, statements)` and bound in-circuit to
//! `public_inputs[3] == statements.len()`:
//!
//! - **Real slots (`s < N`):** each slot runs the full 16,359-row
//!   `BatchTransferAir` verifier block:
//!   1. **`STMT_DIGEST` (rows `0..10`, 2 perms):** hashes `pi_inner[s][0..22]`
//!      via domain-separated `PaddingFreeSponge<Poseidon2BabyBear<24>, 24, 16, 8>`
//!      and either binds directly to `public_inputs[4..12]` (`K == 1`) or
//!      stashes `leaf_digest[s]` into persistent `C_FOLD_LEFT` / `C_FOLD_RIGHT`.
//!   2. **`SPONGE_1/2/3` (rows `10..75`, `75..700`, `1325..1375`, 148 perms):**
//!      in-circuit replay of the entire `p3-uni-stark = "=0.8.0"` +
//!      `HidingFriPcs` `DuplexChallenger` transcript, capturing all 7 MMCS
//!      roots, `alpha`, `zeta`, `pcs_alpha`, 4 FRI `beta`s, `final_poly`, both
//!      canonical 16-bit PoW checks (`< BABY_BEAR_P`), and all 26 raw canonical
//!      query-index words.
//!   3. **`OPEN_BIND` (rows `700..1325`, 125 perms):** replays
//!      `S_open_pre -> S_open_post` over all 1,980 `claimed_openings` elements
//!      and computes exact `SUM_Z_CURR` / `SUM_Z_NEXT`.
//!   4. **`MMCS_AND_FRI` (rows `1375..15207`, 26 queries × 532 rows):**
//!      canonical 31-bit query decomposition, `bitrev15` coset points, all
//!      `26 × 7 = 182` MMCS leaf hashes + positional Merkle paths, in-place
//!      `SUM_X_CURR` / `SUM_X_NEXT`, reduced opening, and all 4 binary-tree FRI
//!      folds ending at `final_poly`.
//!   5. **`OOD_REPLAY` + `PERIODIC_AT_ZETA` + final checks (`15207..16359`):**
//!      evaluates all 448 `BatchTransferAir` constraints in `EF5`, verifies
//!      barycentric periodic evaluations at `zeta`, `Z_H(zeta)`, selectors,
//!      quotient `zps[0..8]`, auxiliary powers, and asserts
//!      `C(zeta) == Z_H(zeta) * Q(zeta)`.
//! - **Padded slot (`s == 3` when `N == 3, K == 4`):** inner verifier periodic
//!   selectors stay zero and the right input of `fold(d2, right)` is pinned
//!   directly to `empty_statement_node()` via verifier-owned periodic constants.
//! - **In-circuit binary Merkle tree folding (`R_FOLD_0..R_FOLD_1+10`, rows
//!   `16359..16379` of slot 1 and slot 3):** runs exact 2-perm
//!   `fold_statement_pair` (`PaddingFreeSponge`, `DOMAIN_FOLD_NODE`) for
//!   `node_01 = fold(d0, d1)` (slot 1 tail, bound to `public_inputs[4..12]` if
//!   `K == 2` or stashed in `C_FOLD_NODE01` if `K == 4`), then `node_23 =
//!   fold(d2, d3_or_empty)` and `root = fold(node_01, node_23)` (slot 3 tail,
//!   bound to `public_inputs[4..12]`), plus full in-circuit pinning of all 14
//!   public inputs (`PROTO_V4_0/1`, `network`, `batch_count`, `root[8]`,
//!   `domain_sep_lo/hi`).
//!
//! Batches with `N == 0` or `N > MAX_P3A4_DIRECT_LEAVES` (`4`) fail closed with
//! `LedgerError::InvalidPrivateStatement`, while [`compute_statements_merkle_root`]
//! and [`verify_statements_merkle_root`] support arbitrary `N <= 4,096`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::fold_tree_ood;

use crate::air::{round_constants, LinearLayers, PARTIAL, W};
use crate::batch_air::{
    build_periodic_columns as build_batch_periodic_columns, generate_perm_rows, BatchTransferAir,
    NUM_PERIODIC as BATCH_NUM_PERIODIC, P_COLS, P_EV_BIND_OUT, P_EV_CHECK_ROOT, P_EV_CONS,
    P_EV_LOAD_A_OUT, P_EV_SEED, P_KEEP_A, P_KEEP_ACC, P_KEEP_B, P_KEEP_DUMMY, P_NX_MERK,
    P_NX_MERK_FIRST, P_NX_MERK_LEVEL, P_NX_N1I, P_NX_N1O, P_NX_N2, P_NX_NF, P_NX_PK, P_PH0, P_RG,
    P_STMT8,
};
use crate::config::{p3a4_prover_config, p3a4_verifier_config, Challenge, Config, StarkProof, Val};
use crate::ext5_air::{
    basis_to_challenge, challenge_to_basis, ext5_add, ext5_mul, ext5_scale_base, ext5_sub,
};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{inner_verifier_config, InnerChallenger, InnerConfig};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, BATCH_FRI_BATCH_POW_BITS, BATCH_FRI_LOG_BLOWUP,
    BATCH_FRI_LOG_FINAL_POLY_LEN, BATCH_FRI_MAX_LOG_ARITY, BATCH_FRI_NUM_QUERIES,
    BATCH_FRI_QUERY_POW_BITS, BATCH_PUBLIC_INPUTS_LEN, EXPECTED_INNER_PROOF_DEGREE_BITS,
    FRI_MAX_LOG_ARITY, FRI_NUM_QUERIES, MAX_INNER_STARK_PROOF_BYTES, NUM_RANDOM_CODEWORDS,
    PROTO_V4_0, PROTO_V4_1, ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2::Poseidon2State;
use crate::public_inputs::validate_statement_shape;
use crate::recursive_aggregator::{
    EXPECTED_INNER_FRI_LOG_ARITIES, EXPECTED_INNER_MERKLE_DEPTH, EXPECTED_INNER_QUOTIENT_CHUNKS,
};
use crate::recursive_fri_air::fold_binary_native;
use crate::recursive_sponge_air::SPONGE_RATE;
use crate::verifier_mmcs::{
    padding_free_sponge_hash, verify_all_p3i3_mmcs_openings, MmcsStepKind,
    MMCS_LEAF_HASH_PERMS_PER_OPENING, MMCS_LEAF_PREIMAGE_LENS, MMCS_NUM_TREES, MMCS_TREE_DEPTHS,
};
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
};
use p3_air::symbolic::AirLayout;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{default_babybear_poseidon2_24, Poseidon2BabyBear};
use p3_challenger::{CanObserve, CanSample, CanSampleBits, DuplexChallenger, GrindingChallenger};
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{
    BasedVectorSpace, Dup, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField,
};
use p3_fri::{
    fold_schedule, BatchMultiOpening, CommitPhaseMultiStep, FriParameters, FriProof, FriShape,
    PcsShape, PcsVerifierTranscript, VerifierTranscript as FriVerifierTranscript,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::PrunedMerklePaths;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::{CryptographicPermutation, MerkleCap, Permutation};
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, Commitments, OpenedValues, StarkGenericConfig,
    StarkShape, StarkVerifierTranscript,
};

/// 4-byte magic prefix for `P3A4` folded proofs (domain-separated from `P3I3`/`P3B2`/`P3A3`).
pub const FOLD_PROOF_MAGIC: [u8; 4] = *b"P3A4";

/// Wire codec version for `P3A4`.
pub const FOLD_PROOF_VERSION: u8 = 1;

/// Constant 14-word public input length:
/// `[PROTO_V4_0, PROTO_V4_1, network_tag, batch_count, statements_merkle_root[8], domain_sep_lo, domain_sep_hi]`.
pub const P3A4_PUBLIC_INPUTS_LEN: usize = 14;

/// Maximum serialized byte length for a `P3A4` proof envelope (512 KiB;
/// measured sizes: N=1 ~332 KiB, N=2 ~339 KiB, N=3 ~351 KiB, N=4 ~352 KiB).
pub const MAX_P3A4_PROOF_BYTES: usize = 524_288;

/// Maximum number of real statements verified and folded directly in a single
/// `InnerVerifierAir` proof (`K = N.next_power_of_two() in {1, 2, 4}`).
pub const MAX_P3A4_DIRECT_LEAVES: usize = 4;

/// Maximum batch size accepted by the standalone binary `statements_merkle_root` helpers.
pub const MAX_P3A4_STATEMENTS_TREE_LEAVES: usize = 4_096;

/// Per-slot base trace height for `InnerVerifierAir` (`2^14 = 16,384` rows).
pub const EXPECTED_INNER_VERIFIER_TRACE_HEIGHT: usize = 16_384;

/// Extended ZK `degree_bits` for a single-slot (`K = 1`) `InnerVerifierAir` (`14 + 1 = 15`).
pub const EXPECTED_INNER_VERIFIER_DEGREE_BITS: usize = 14 + ZK_DEGREE_BITS_OFFSET;

/// Compute the required power-of-two slot capacity `K in {1, 2, 4}` for `batch_count in 1..=4`.
pub fn expected_p3a4_slot_count(batch_count: usize) -> Result<usize, LedgerError> {
    if batch_count == 0 || batch_count > MAX_P3A4_DIRECT_LEAVES {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    Ok(batch_count.next_power_of_two())
}

/// Compute the required `InnerVerifierAir` trace height (`K * 16,384`) for `batch_count in 1..=4`.
pub fn expected_p3a4_trace_height(batch_count: usize) -> Result<usize, LedgerError> {
    let k = expected_p3a4_slot_count(batch_count)?;
    Ok(k * EXPECTED_INNER_VERIFIER_TRACE_HEIGHT)
}

/// Compute the required extended ZK `degree_bits` (`14 + log2(K) + ZK_DEGREE_BITS_OFFSET`)
/// for `batch_count in 1..=4`.
pub fn expected_p3a4_degree_bits(batch_count: usize) -> Result<usize, LedgerError> {
    let k = expected_p3a4_slot_count(batch_count)?;
    Ok(14 + k.trailing_zeros() as usize + ZK_DEGREE_BITS_OFFSET)
}

const STMT_LEAF_TAG: u32 = 0x1001;
const STMT_NODE_TAG: u32 = 0x1002;
const STMT_EMPTY_TAG: u32 = 0x1003;

// =============================================================================
// 1. Binary Poseidon2 `statements_merkle_root` & 14-word Public Inputs
// =============================================================================

/// Domain-separated `PaddingFreeSponge<Poseidon2BabyBear<24>, 24, 16, 8>` leaf
/// digest of one inner statement's canonical 22-word `pi_inner` transcript input.
pub fn statement_digest(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
) -> Result<[Val; 8], LedgerError> {
    validate_statement_shape(statement)?;
    let pi_inner = build_inner_public_inputs(network, statement)?;
    let mut pre = [Val::ZERO; 3 + BATCH_PUBLIC_INPUTS_LEN];
    pre[0] = Val::new(PROTO_V4_0);
    pre[1] = Val::new(PROTO_V4_1);
    pre[2] = Val::new(STMT_LEAF_TAG);
    for (i, &w) in pi_inner.iter().enumerate() {
        pre[3 + i] = Val::new(w);
    }
    Ok(padding_free_sponge_hash(&pre))
}

/// Domain-separated sentinel digest used to pad odd trailing levels in the
/// binary statement Merkle tree (eliminating duplicate-leaf CVE-2012-2459 ambiguity).
pub fn empty_statement_node() -> [Val; 8] {
    padding_free_sponge_hash(&[
        Val::new(PROTO_V4_0),
        Val::new(PROTO_V4_1),
        Val::new(STMT_EMPTY_TAG),
    ])
}

/// Domain-separated 2-to-1 binary Poseidon2 internal node compression for the
/// statement Merkle tree.
pub fn fold_statement_pair(left: &[Val; 8], right: &[Val; 8]) -> [Val; 8] {
    let mut pre = [Val::ZERO; 24];
    pre[0..8].copy_from_slice(left);
    pre[8..16].copy_from_slice(right);
    pre[16] = Val::new(PROTO_V4_0);
    pre[17] = Val::new(PROTO_V4_1);
    pre[18] = Val::new(STMT_NODE_TAG);
    padding_free_sponge_hash(&pre)
}

/// Compute the binary Poseidon2 Merkle root over `statements` (`1..=4096`).
pub fn compute_statements_merkle_root(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
) -> Result<[Val; 8], LedgerError> {
    if statements.is_empty() || statements.len() > MAX_P3A4_STATEMENTS_TREE_LEAVES {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut level = Vec::with_capacity(statements.len());
    for stmt in statements {
        level.push(statement_digest(network, stmt)?);
    }
    if level.len() == 1 {
        return Ok(level[0]);
    }
    let empty = empty_statement_node();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                &empty
            };
            next.push(fold_statement_pair(left, right));
            i += 2;
        }
        level = next;
    }
    Ok(level[0])
}

/// Verify that `statements` hash to `expected_root` on `network`.
pub fn verify_statements_merkle_root(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    expected_root: &[Val; 8],
) -> Result<(), LedgerError> {
    let computed = compute_statements_merkle_root(network, statements)?;
    if computed != *expected_root {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

/// Derive the canonical `(domain_sep_lo, domain_sep_hi)` pair binding `network.chain_id()`.
pub fn p3a4_domain_sep(network: LedgerNetwork) -> (u16, u16) {
    let cid = network.chain_id();
    ((cid & 0xFFFF) as u16, ((cid >> 16) & 0xFFFF) as u16)
}

/// Build the constant 14-word public inputs vector for `P3A4`.
pub fn build_p3a4_public_inputs(
    network: LedgerNetwork,
    batch_count: u32,
    statements_merkle_root: &[Val; 8],
) -> Result<[u32; P3A4_PUBLIC_INPUTS_LEN], LedgerError> {
    if batch_count == 0 || batch_count as usize > MAX_P3A4_STATEMENTS_TREE_LEAVES {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let (dom_lo, dom_hi) = p3a4_domain_sep(network);
    let mut pi = [0u32; P3A4_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V4_0;
    pi[1] = PROTO_V4_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = batch_count;
    for i in 0..8 {
        let w = statements_merkle_root[i].as_canonical_u32();
        if w >= BABY_BEAR_P {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
        pi[4 + i] = w;
    }
    pi[12] = u32::from(dom_lo);
    pi[13] = u32::from(dom_hi);
    Ok(pi)
}

// =============================================================================
// 2. Compact Canonical `P3A4` Wire Codec (ZERO `inner_proofs` on the wire!)
// =============================================================================

/// Decoded `P3A4` wire envelope (46-byte header + one compact outer SHA-256-FRI proof).
pub struct P3a4Proof {
    pub network: LedgerNetwork,
    pub batch_count: u32,
    pub statements_merkle_root: [Val; 8],
    pub domain_sep_lo: u16,
    pub domain_sep_hi: u16,
    pub outer_proof: StarkProof,
}

const EXT_DEG: usize = 5;
const HIDING_SALT_LEN: usize = 4;
const MAX_CODEC_QUERIES: usize = FRI_NUM_QUERIES;
const MAX_CODEC_INPUT_BATCHES: usize = 16;
const MAX_CODEC_MATS: usize = 64;
const MAX_CODEC_MAT_WIDTH: usize = 4096;
const MAX_CODEC_COMMIT_STEPS: usize = 64;
const MAX_CODEC_SIB_PER_Q: usize = 1 << FRI_MAX_LOG_ARITY;
const MAX_CODEC_CHUNKS: usize = 64;
const MAX_CODEC_CHUNK_COLS: usize = 16;
const MAX_CODEC_RAND_ROUNDS: usize = 16;
const MAX_CODEC_RAND_PTS: usize = 16;
const MAX_CODEC_RAND_VALS: usize = 1024;
const MAX_CODEC_SIBLING_HASHES: usize = 8192;
const MAX_CODEC_FINAL_POLY: usize = 4096;
const MAX_TOTAL_ALLOCATED_ELEMENTS: usize = 1_048_576;

type Cap = MerkleCap<Val, [u8; 32]>;
type HidingMultiProof = (Vec<Vec<Vec<Val>>>, PrunedMerklePaths<u8, 32>);

struct CodecWriter {
    buf: Vec<u8>,
}
impl CodecWriter {
    fn new() -> Self {
        Self { buf: Vec::with_capacity(131_072) }
    }
    fn push_u8(&mut self, v: usize) -> Result<(), LedgerError> {
        self.buf.push(u8::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?);
        Ok(())
    }
    fn push_u16(&mut self, v: usize) -> Result<(), LedgerError> {
        self.buf.extend_from_slice(&u16::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?.to_le_bytes());
        Ok(())
    }
    fn push_val(&mut self, x: Val) {
        self.buf.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    fn push_challenge(&mut self, x: &Challenge) {
        for c in <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(x) {
            self.push_val(*c);
        }
    }
    fn push_cap(&mut self, cap: &Cap) -> Result<(), LedgerError> {
        let roots = cap.roots();
        if roots.len() != 1 { return Err(LedgerError::InvalidStarkProof); }
        self.buf.extend_from_slice(&roots[0]);
        Ok(())
    }
    fn push_hiding_multiproof(&mut self, mp: &HidingMultiProof) -> Result<(), LedgerError> {
        let (salts, pruned) = mp;
        let num_queries = salts.len();
        self.push_u16(num_queries)?;
        let num_mats = salts.first().map(|q| q.len()).unwrap_or(0);
        self.push_u8(num_mats)?;
        for q_salts in salts {
            if q_salts.len() != num_mats { return Err(LedgerError::InvalidStarkProof); }
            for s in q_salts {
                if s.len() != HIDING_SALT_LEN { return Err(LedgerError::InvalidStarkProof); }
                for v in s { self.push_val(*v); }
            }
        }
        self.push_u16(pruned.sibling_hashes.len())?;
        for h in &pruned.sibling_hashes { self.buf.extend_from_slice(h); }
        Ok(())
    }
}

struct CodecReader<'a> {
    data: &'a [u8],
    pos: usize,
    alloc_budget: usize,
}
impl<'a> CodecReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, alloc_budget: MAX_TOTAL_ALLOCATED_ELEMENTS }
    }
    fn remaining(&self) -> usize { self.data.len() - self.pos }
    fn ensure_bytes(&self, count: usize, elem_size: usize) -> Result<(), LedgerError> {
        if count.checked_mul(elem_size).ok_or(LedgerError::InvalidStarkProof)? > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(())
    }
    fn charge_alloc(&mut self, units: usize) -> Result<(), LedgerError> {
        self.alloc_budget = self.alloc_budget.checked_sub(units).ok_or(LedgerError::InvalidStarkProof)?;
        Ok(())
    }
    fn ensure_capped(count: usize, cap: usize) -> Result<(), LedgerError> {
        if count > cap { return Err(LedgerError::InvalidStarkProof); }
        Ok(())
    }
    fn ensure_rectangular(outer: usize, inner: usize) -> Result<(), LedgerError> {
        if outer > 0 && inner == 0 { return Err(LedgerError::InvalidStarkProof); }
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if n > self.remaining() { return Err(LedgerError::InvalidStarkProof); }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<usize, LedgerError> { Ok(usize::from(self.take(1)?[0])) }
    fn read_u16(&mut self) -> Result<usize, LedgerError> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_le_bytes([b[0], b[1]])))
    }
    fn read_u32(&mut self) -> Result<u32, LedgerError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_val(&mut self) -> Result<Val, LedgerError> {
        let x = self.read_u32()?;
        if x >= BABY_BEAR_P { return Err(LedgerError::NonCanonicalFieldEncoding); }
        Ok(Val::new(x))
    }
    fn read_challenge(&mut self) -> Result<Challenge, LedgerError> {
        let mut coeffs = [Val::ZERO; EXT_DEG];
        for c in &mut coeffs { *c = self.read_val()?; }
        Ok(basis_to_challenge(coeffs))
    }
    fn read_cap(&mut self) -> Result<Cap, LedgerError> {
        let mut d = [0u8; 32];
        d.copy_from_slice(self.take(32)?);
        Ok(MerkleCap::new(vec![d]))
    }
    fn read_hiding_multiproof(&mut self) -> Result<HidingMultiProof, LedgerError> {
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
        self.charge_alloc(total_salts.saturating_add(num_queries.saturating_mul(num_mats.saturating_add(1))))?;
        let mut salts = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_salts = Vec::with_capacity(num_mats);
            for _ in 0..num_mats {
                let mut s = Vec::with_capacity(HIDING_SALT_LEN);
                for _ in 0..HIDING_SALT_LEN { s.push(self.read_val()?); }
                q_salts.push(s);
            }
            salts.push(q_salts);
        }
        let num_sibs = self.read_u16()?;
        Self::ensure_capped(num_sibs, MAX_CODEC_SIBLING_HASHES)?;
        self.ensure_bytes(num_sibs, 32)?;
        self.charge_alloc(num_sibs)?;
        let mut sibling_hashes = Vec::with_capacity(num_sibs);
        for _ in 0..num_sibs {
            let mut d = [0u8; 32];
            d.copy_from_slice(self.take(32)?);
            sibling_hashes.push(d);
        }
        Ok((salts, PrunedMerklePaths { sibling_hashes }))
    }
}

/// Encode a [`P3a4Proof`] into compact canonical `P3A4` wire bytes (46-byte header + outer proof).
pub fn encode_p3a4_proof(proof: &P3a4Proof, expected_width: usize) -> Result<Vec<u8>, LedgerError> {
    let expected_deg = expected_p3a4_degree_bits(proof.batch_count as usize)?;
    let sp = &proof.outer_proof;
    if sp.degree_bits != expected_deg {
        return Err(LedgerError::InvalidStarkProof);
    }
    let random_com = sp.commitments.random.as_ref().ok_or(LedgerError::InvalidStarkProof)?;
    let trace_next = sp.opened_values.trace_next.as_ref().ok_or(LedgerError::InvalidStarkProof)?;
    let random_evals = sp.opened_values.random.as_ref().ok_or(LedgerError::InvalidStarkProof)?;
    if sp.opened_values.preprocessed.is_some()
        || sp.opened_values.trace_local.len() != expected_width
        || trace_next.len() != expected_width
        || random_evals.len() != NUM_RANDOM_CODEWORDS
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut w = CodecWriter::new();
    w.buf.extend_from_slice(&FOLD_PROOF_MAGIC);
    w.buf.push(FOLD_PROOF_VERSION);
    w.buf.push(proof.network.tag_byte());
    w.buf.extend_from_slice(&proof.batch_count.to_le_bytes());
    for &limb in &proof.statements_merkle_root {
        let x = limb.as_canonical_u32();
        if x >= BABY_BEAR_P { return Err(LedgerError::NonCanonicalFieldEncoding); }
        w.buf.extend_from_slice(&x.to_le_bytes());
    }
    w.buf.extend_from_slice(&proof.domain_sep_lo.to_le_bytes());
    w.buf.extend_from_slice(&proof.domain_sep_hi.to_le_bytes());
    debug_assert_eq!(w.buf.len(), 46);

    w.push_u8(sp.degree_bits)?;
    w.push_val(sp.ood_pow_witness);
    w.push_cap(&sp.commitments.trace)?;
    w.push_cap(&sp.commitments.quotient_chunks)?;
    w.push_cap(random_com)?;
    for x in &sp.opened_values.trace_local { w.push_challenge(x); }
    for x in trace_next { w.push_challenge(x); }
    let num_chunks = sp.opened_values.quotient_chunks.len();
    let chunk_cols = sp.opened_values.quotient_chunks.first().map(|c| c.len()).unwrap_or(0);
    w.push_u8(num_chunks)?;
    w.push_u8(chunk_cols)?;
    for ch in &sp.opened_values.quotient_chunks {
        if ch.len() != chunk_cols { return Err(LedgerError::InvalidStarkProof); }
        for x in ch { w.push_challenge(x); }
    }
    for x in random_evals { w.push_challenge(x); }
    let (rand_openings, fri) = &sp.opening_proof;
    w.push_u8(rand_openings.len())?;
    for round in rand_openings {
        w.push_u8(round.len())?;
        for mat in round {
            w.push_u8(mat.len())?;
            for pt in mat {
                w.push_u8(pt.len())?;
                for x in pt { w.push_challenge(x); }
            }
        }
    }
    w.push_val(fri.batch_pow_witness);
    w.push_u8(fri.commit_phase_commits.len())?;
    for cap in &fri.commit_phase_commits { w.push_cap(cap)?; }
    w.push_u8(fri.commit_pow_witnesses.len())?;
    for &pw in &fri.commit_pow_witnesses { w.push_val(pw); }
    w.push_u8(fri.input_openings.len())?;
    for batch in &fri.input_openings {
        let num_queries = batch.opened_values.len();
        let num_mats = batch.opened_values.first().map(|q| q.len()).unwrap_or(0);
        w.push_u16(num_queries)?;
        w.push_u8(num_mats)?;
        let mat_widths: Vec<usize> = batch
            .opened_values
            .first()
            .map(|q| q.iter().map(|r| r.len()).collect())
            .unwrap_or_default();
        for &mw in &mat_widths { w.push_u16(mw)?; }
        for q_rows in &batch.opened_values {
            if q_rows.len() != num_mats { return Err(LedgerError::InvalidStarkProof); }
            for (m, row) in q_rows.iter().enumerate() {
                if row.len() != mat_widths[m] { return Err(LedgerError::InvalidStarkProof); }
                for &v in row { w.push_val(v); }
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
            if q_sibs.len() != sib_per_q { return Err(LedgerError::InvalidStarkProof); }
            for x in q_sibs { w.push_challenge(x); }
        }
        w.push_hiding_multiproof(&step.opening_proof)?;
    }
    w.push_u16(fri.final_poly.len())?;
    for x in &fri.final_poly { w.push_challenge(x); }
    w.push_val(fri.query_pow_witness);
    if w.buf.len() > MAX_P3A4_PROOF_BYTES { return Err(LedgerError::ProofTooLarge); }
    Ok(w.buf)
}

/// Fail-closed decoder for compact canonical `P3A4` wire bytes.
pub fn decode_p3a4_proof(bytes: &[u8], expected_width: usize) -> Result<P3a4Proof, LedgerError> {
    if bytes.len() > MAX_P3A4_PROOF_BYTES { return Err(LedgerError::ProofTooLarge); }
    if bytes.len() < 46 { return Err(LedgerError::InvalidStarkProof); }
    let mut r = CodecReader::new(bytes);
    if r.take(4)? != FOLD_PROOF_MAGIC { return Err(LedgerError::InvalidStarkProof); }
    if r.read_u8()? != FOLD_PROOF_VERSION as usize { return Err(LedgerError::InvalidStarkProof); }
    let network = LedgerNetwork::from_tag_byte(r.take(1)?[0]).ok_or(LedgerError::InvalidStarkProof)?;
    let batch_count = r.read_u32()?;
    let expected_deg = expected_p3a4_degree_bits(batch_count as usize)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let mut statements_merkle_root = [Val::ZERO; 8];
    for limb in &mut statements_merkle_root { *limb = r.read_val()?; }
    let domain_sep_lo = r.read_u16()? as u16;
    let domain_sep_hi = r.read_u16()? as u16;
    let degree_bits = r.read_u8()?;
    if degree_bits != expected_deg {
        return Err(LedgerError::InvalidStarkProof);
    }
    let ood_pow_witness = r.read_val()?;
    let commitments = Commitments {
        trace: r.read_cap()?,
        quotient_chunks: r.read_cap()?,
        random: Some(r.read_cap()?),
    };
    if expected_width == 0 || expected_width > MAX_CODEC_MAT_WIDTH {
        return Err(LedgerError::InvalidStarkProof);
    }
    r.ensure_bytes(expected_width * 2, EXT_DEG * 4)?;
    r.charge_alloc(expected_width * 2)?;
    let mut trace_local = Vec::with_capacity(expected_width);
    for _ in 0..expected_width { trace_local.push(r.read_challenge()?); }
    let mut trace_next = Vec::with_capacity(expected_width);
    for _ in 0..expected_width { trace_next.push(r.read_challenge()?); }
    let num_chunks = r.read_u8()?;
    let chunk_cols = r.read_u8()?;
    CodecReader::ensure_capped(num_chunks, MAX_CODEC_CHUNKS)?;
    CodecReader::ensure_capped(chunk_cols, MAX_CODEC_CHUNK_COLS)?;
    CodecReader::ensure_rectangular(num_chunks, chunk_cols)?;
    let total_q = num_chunks.checked_mul(chunk_cols).ok_or(LedgerError::InvalidStarkProof)?;
    r.ensure_bytes(total_q, EXT_DEG * 4)?;
    r.charge_alloc(total_q.saturating_add(num_chunks))?;
    let mut quotient_chunks = Vec::with_capacity(num_chunks);
    for _ in 0..num_chunks {
        let mut ch = Vec::with_capacity(chunk_cols);
        for _ in 0..chunk_cols { ch.push(r.read_challenge()?); }
        quotient_chunks.push(ch);
    }
    r.ensure_bytes(NUM_RANDOM_CODEWORDS, EXT_DEG * 4)?;
    let mut random_evals = Vec::with_capacity(NUM_RANDOM_CODEWORDS);
    for _ in 0..NUM_RANDOM_CODEWORDS { random_evals.push(r.read_challenge()?); }
    let opened_values = OpenedValues {
        trace_local,
        trace_next: Some(trace_next),
        preprocessed: None,
        quotient_chunks,
        random: Some(random_evals),
    };
    let num_rand_rounds = r.read_u8()?;
    CodecReader::ensure_capped(num_rand_rounds, MAX_CODEC_RAND_ROUNDS)?;
    r.ensure_bytes(num_rand_rounds, 1)?;
    r.charge_alloc(num_rand_rounds)?;
    let mut rand_openings = Vec::with_capacity(num_rand_rounds);
    for _ in 0..num_rand_rounds {
        let num_mats = r.read_u8()?;
        CodecReader::ensure_capped(num_mats, MAX_CODEC_MATS)?;
        r.ensure_bytes(num_mats, 1)?;
        r.charge_alloc(num_mats)?;
        let mut round = Vec::with_capacity(num_mats);
        for _ in 0..num_mats {
            let num_pts = r.read_u8()?;
            CodecReader::ensure_capped(num_pts, MAX_CODEC_RAND_PTS)?;
            r.ensure_bytes(num_pts, 1)?;
            r.charge_alloc(num_pts)?;
            let mut mat = Vec::with_capacity(num_pts);
            for _ in 0..num_pts {
                let len = r.read_u8()?;
                CodecReader::ensure_capped(len, MAX_CODEC_RAND_VALS)?;
                r.ensure_bytes(len, EXT_DEG * 4)?;
                r.charge_alloc(len)?;
                let mut pt = Vec::with_capacity(len);
                for _ in 0..len { pt.push(r.read_challenge()?); }
                mat.push(pt);
            }
            round.push(mat);
        }
        rand_openings.push(round);
    }
    let batch_pow_witness = r.read_val()?;
    let num_commits = r.read_u8()?;
    CodecReader::ensure_capped(num_commits, MAX_CODEC_COMMIT_STEPS)?;
    r.ensure_bytes(num_commits, 32)?;
    r.charge_alloc(num_commits)?;
    let mut commit_phase_commits = Vec::with_capacity(num_commits);
    for _ in 0..num_commits { commit_phase_commits.push(r.read_cap()?); }
    let num_pows = r.read_u8()?;
    CodecReader::ensure_capped(num_pows, MAX_CODEC_COMMIT_STEPS)?;
    r.ensure_bytes(num_pows, 4)?;
    r.charge_alloc(num_pows)?;
    let mut commit_pow_witnesses = Vec::with_capacity(num_pows);
    for _ in 0..num_pows { commit_pow_witnesses.push(r.read_val()?); }
    let num_input_batches = r.read_u8()?;
    CodecReader::ensure_capped(num_input_batches, MAX_CODEC_INPUT_BATCHES)?;
    r.ensure_bytes(num_input_batches, 3)?;
    r.charge_alloc(num_input_batches)?;
    let mut input_openings: Vec<BatchMultiOpening<Val, crate::config::ValMmcs>> =
        Vec::with_capacity(num_input_batches);
    for _ in 0..num_input_batches {
        let num_queries = r.read_u16()?;
        let num_mats = r.read_u8()?;
        CodecReader::ensure_capped(num_queries, MAX_CODEC_QUERIES)?;
        CodecReader::ensure_capped(num_mats, MAX_CODEC_MATS)?;
        CodecReader::ensure_rectangular(num_queries, num_mats)?;
        r.ensure_bytes(num_mats, 2)?;
        let mut mat_widths = Vec::with_capacity(num_mats);
        let mut row_vals_sum = 0usize;
        for _ in 0..num_mats {
            let mw = r.read_u16()?;
            if mw == 0 || mw > MAX_CODEC_MAT_WIDTH { return Err(LedgerError::InvalidStarkProof); }
            row_vals_sum = row_vals_sum.checked_add(mw).ok_or(LedgerError::InvalidStarkProof)?;
            mat_widths.push(mw);
        }
        let total_vals = num_queries.checked_mul(row_vals_sum).ok_or(LedgerError::InvalidStarkProof)?;
        r.ensure_bytes(total_vals, 4)?;
        r.charge_alloc(total_vals.saturating_add(num_queries.saturating_mul(num_mats.saturating_add(1))))?;
        let mut opened = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_rows = Vec::with_capacity(num_mats);
            for &mw in &mat_widths {
                let mut row = Vec::with_capacity(mw);
                for _ in 0..mw { row.push(r.read_val()?); }
                q_rows.push(row);
            }
            opened.push(q_rows);
        }
        input_openings.push(BatchMultiOpening {
            opened_values: opened,
            opening_proof: r.read_hiding_multiproof()?,
        });
    }
    let num_commit_steps = r.read_u8()?;
    CodecReader::ensure_capped(num_commit_steps, MAX_CODEC_COMMIT_STEPS)?;
    r.ensure_bytes(num_commit_steps, 3)?;
    r.charge_alloc(num_commit_steps)?;
    let mut commit_phase_openings: Vec<
        CommitPhaseMultiStep<Challenge, crate::config::ChallengeMmcs>,
    > = Vec::with_capacity(num_commit_steps);
    for _ in 0..num_commit_steps {
        let num_queries = r.read_u16()?;
        let sib_per_q = r.read_u8()?;
        CodecReader::ensure_capped(num_queries, MAX_CODEC_QUERIES)?;
        CodecReader::ensure_capped(sib_per_q, MAX_CODEC_SIB_PER_Q)?;
        CodecReader::ensure_rectangular(num_queries, sib_per_q)?;
        let total_sibs = num_queries.checked_mul(sib_per_q).ok_or(LedgerError::InvalidStarkProof)?;
        r.ensure_bytes(total_sibs, EXT_DEG * 4)?;
        r.charge_alloc(total_sibs.saturating_add(num_queries))?;
        let mut sibling_values = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_sibs = Vec::with_capacity(sib_per_q);
            for _ in 0..sib_per_q { q_sibs.push(r.read_challenge()?); }
            sibling_values.push(q_sibs);
        }
        commit_phase_openings.push(CommitPhaseMultiStep {
            sibling_values,
            opening_proof: r.read_hiding_multiproof()?,
        });
    }
    let final_poly_len = r.read_u16()?;
    CodecReader::ensure_capped(final_poly_len, MAX_CODEC_FINAL_POLY)?;
    r.ensure_bytes(final_poly_len, EXT_DEG * 4)?;
    r.charge_alloc(final_poly_len)?;
    let mut final_poly = Vec::with_capacity(final_poly_len);
    for _ in 0..final_poly_len { final_poly.push(r.read_challenge()?); }
    let query_pow_witness = r.read_val()?;
    if r.remaining() != 0 { return Err(LedgerError::InvalidStarkProof); }
    Ok(P3a4Proof {
        network,
        batch_count,
        statements_merkle_root,
        domain_sep_lo,
        domain_sep_hi,
        outer_proof: StarkProof {
            commitments,
            opened_values,
            opening_proof: (
                rand_openings,
                FriProof {
                    batch_pow_witness,
                    commit_phase_commits,
                    commit_pow_witnesses,
                    input_openings,
                    commit_phase_openings,
                    final_poly,
                    query_pow_witness,
                },
            ),
            degree_bits,
            ood_pow_witness,
        },
    })
}

// =============================================================================
// 3. Fixed P3I3 DuplexChallenger Transcript Template (zero proof data needed!)
// =============================================================================

#[derive(Clone)]
struct TemplatePerm {
    inner: Poseidon2BabyBear<24>,
    log: Arc<Mutex<Vec<(Poseidon2State, Poseidon2State)>>>,
}
impl TemplatePerm {
    fn new() -> (Self, Arc<Mutex<Vec<(Poseidon2State, Poseidon2State)>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (Self { inner: default_babybear_poseidon2_24(), log: Arc::clone(&log) }, log)
    }
}
impl Permutation<Poseidon2State> for TemplatePerm {
    fn permute_mut(&self, input: &mut Poseidon2State) {
        let before = *input;
        self.inner.permute_mut(input);
        self.log.lock().expect("template lock").push((before, *input));
    }
}
impl CryptographicPermutation<Poseidon2State> for TemplatePerm {}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl Permutation<[p3_baby_bear::PackedBabyBearNeon; W]> for TemplatePerm {
    fn permute_mut(&self, input: &mut [p3_baby_bear::PackedBabyBearNeon; W]) { self.inner.permute_mut(input); }
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl CryptographicPermutation<[p3_baby_bear::PackedBabyBearNeon; W]> for TemplatePerm {}
#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(target_feature = "avx512f")))]
impl Permutation<[p3_baby_bear::PackedBabyBearAVX2; W]> for TemplatePerm {
    fn permute_mut(&self, input: &mut [p3_baby_bear::PackedBabyBearAVX2; W]) { self.inner.permute_mut(input); }
}
#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(target_feature = "avx512f")))]
impl CryptographicPermutation<[p3_baby_bear::PackedBabyBearAVX2; W]> for TemplatePerm {}
#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
impl Permutation<[p3_baby_bear::PackedBabyBearAVX512; W]> for TemplatePerm {
    fn permute_mut(&self, input: &mut [p3_baby_bear::PackedBabyBearAVX512; W]) { self.inner.permute_mut(input); }
}
#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
impl CryptographicPermutation<[p3_baby_bear::PackedBabyBearAVX512; W]> for TemplatePerm {}

const SPONGE_NUM_STEPS: usize = 148;

struct SpongeTemplateStep {
    num_absorbed: u8,
    pinned: [Option<Val>; SPONGE_RATE],
}

fn inner_quotient_domains_params() -> Result<([Val; 8], [[Val; 8]; 8]), LedgerError> {
    let config = inner_verifier_config();
    let pcs = config.pcs();
    type InnerPcsT = <InnerConfig as StarkGenericConfig>::Pcs;
    let trace_domain = <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
        pcs,
        1usize << EXPECTED_INNER_PROOF_DEGREE_BITS,
    );
    let q_domain = trace_domain
        .try_create_disjoint_domain((1usize << EXPECTED_INNER_PROOF_DEGREE_BITS) << 2)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let doms = q_domain.split_domains(EXPECTED_INNER_QUOTIENT_CHUNKS);
    let s512 = core::array::from_fn(|i| doms[i].shift_inverse().exp_power_of_2(9));
    let mut dinv = [[Val::ONE; 8]; 8];
    for i in 0..8 {
        for j in 0..8 {
            if j != i {
                dinv[i][j] = doms[j].vanishing_poly_at_point(doms[i].first_point()).inverse();
            }
        }
    }
    Ok((s512, dinv))
}

fn p3i3_sponge_template(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
) -> Result<[SpongeTemplateStep; SPONGE_NUM_STEPS], LedgerError> {
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let degree_bits = EXPECTED_INNER_PROOF_DEGREE_BITS;
    let base_degree_bits = degree_bits - ZK_DEGREE_BITS_OFFSET;
    let ext_degree = 1usize << degree_bits;

    type InnerPcsT = <InnerConfig as StarkGenericConfig>::Pcs;
    type RecCh = DuplexChallenger<Val, TemplatePerm, 24, 16>;

    let trace_domain = <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, ext_degree);
    let init_trace_domain = <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, 1usize << base_degree_bits);
    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let log_q = get_log_num_quotient_chunks_for_domain::<Val, _>(&air, layout, init_trace_domain, config.is_zk());
    let num_chunks = 1usize << (log_q + config.is_zk());
    let quotient_domain = trace_domain.try_create_disjoint_domain(ext_degree << log_q).ok_or(LedgerError::InvalidStarkProof)?;
    let rand_domains: Vec<_> = quotient_domain
        .split_domains(num_chunks)
        .into_iter()
        .map(|d| <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, d.size() << config.is_zk()))
        .collect();

    let dummy_cap = MerkleCap::new(vec![[Val::ZERO; 8]]);
    let dummy_q_mats = rand_domains.into_iter().map(|d| (d, vec![(Challenge::ZERO, vec![Challenge::ZERO; 10])])).collect();
    let claims: Vec<p3_commit::CommitmentOpening<Challenge, MerkleCap<Val, [Val; 8]>, _>> = vec![
        (dummy_cap.clone(), vec![(trace_domain, vec![(Challenge::ZERO, vec![Challenge::ZERO; 10])])]).into(),
        (dummy_cap.clone(), vec![(trace_domain, vec![(Challenge::ZERO, vec![Challenge::ZERO; 153]), (Challenge::ZERO, vec![Challenge::ZERO; 153])])]).into(),
        (dummy_cap.clone(), dummy_q_mats).into(),
    ];
    let perm = default_babybear_poseidon2_24();
    let val_mmcs = crate::inner_config::InnerValMmcs::new(
        crate::inner_config::InnerFieldHash::new(perm.clone()),
        crate::inner_config::InnerCompress::new(perm),
        0,
        rand::SeedableRng::seed_from_u64(0),
    );
    let fri_params = FriParameters {
        log_blowup: BATCH_FRI_LOG_BLOWUP,
        log_final_poly_len: BATCH_FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: BATCH_FRI_MAX_LOG_ARITY,
        num_queries: BATCH_FRI_NUM_QUERIES,
        batch_proof_of_work_bits: BATCH_FRI_BATCH_POW_BITS,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: BATCH_FRI_QUERY_POW_BITS,
        mmcs: crate::inner_config::InnerChallengeMmcs::new(val_mmcs),
    };
    let log_arities = fold_schedule(&[EXPECTED_INNER_MERKLE_DEPTH], fri_params.log_blowup + fri_params.log_final_poly_len, fri_params.max_log_arity);

    #[derive(Clone)]
    struct NoFailGrind<C>(C);
    impl<C: CanObserve<Val>> CanObserve<Val> for NoFailGrind<C> {
        fn observe(&mut self, value: Val) { self.0.observe(value); }
    }
    impl<C: CanObserve<[Val; 8]>> CanObserve<[Val; 8]> for NoFailGrind<C> {
        fn observe(&mut self, value: [Val; 8]) { self.0.observe(value); }
    }
    impl<C: CanObserve<MerkleCap<Val, [Val; 8]>>> CanObserve<MerkleCap<Val, [Val; 8]>> for NoFailGrind<C> {
        fn observe(&mut self, value: MerkleCap<Val, [Val; 8]>) { self.0.observe(value); }
    }
    impl<'a, C: CanObserve<&'a MerkleCap<Val, [Val; 8]>>> CanObserve<&'a MerkleCap<Val, [Val; 8]>> for NoFailGrind<C> {
        fn observe(&mut self, value: &'a MerkleCap<Val, [Val; 8]>) { self.0.observe(value); }
    }
    impl<C: CanSample<Val>> CanSample<Val> for NoFailGrind<C> {
        fn sample(&mut self) -> Val { self.0.sample() }
    }
    impl<C: CanSample<Challenge>> CanSample<Challenge> for NoFailGrind<C> {
        fn sample(&mut self) -> Challenge { self.0.sample() }
    }
    impl<C: CanSampleBits<usize>> CanSampleBits<usize> for NoFailGrind<C> {
        fn sample_bits(&mut self, bits: usize) -> usize { self.0.sample_bits(bits) }
    }
    impl<C: CanObserve<Val> + CanSampleBits<usize> + Clone + Send + Sync> GrindingChallenger for NoFailGrind<C> {
        type Witness = Val;
        fn grind(&mut self, _bits: usize) -> Val { Val::ZERO }
        fn check_witness(&mut self, bits: usize, witness: Val) -> bool {
            if bits > 0 { self.0.observe(witness); let _ = self.0.sample_bits(bits); }
            true
        }
    }

    let (rec_perm, rec_log) = TemplatePerm::new();
    let mut ch = NoFailGrind(RecCh::new(rec_perm));
    let mut stark_tx = StarkVerifierTranscript::<NoFailGrind<RecCh>, Val, Challenge>::new(
        &mut ch,
        StarkShape::new::<Val, BatchTransferAir>(&air, 0, degree_bits, base_degree_bits, num_chunks, true, config.ood_proof_of_work_bits()),
    );
    let _ = stark_tx.constraint_phase(dummy_cap.clone(), None, &pi).map_err(|_| LedgerError::InvalidStarkProof)?;
    let _ = stark_tx.ood_phase(dummy_cap.clone(), Some(dummy_cap.clone()), Val::ZERO).map_err(|_| LedgerError::InvalidStarkProof)?;
    stark_tx.delegate(|ch_pcs| {
        let mut pcs_tx = PcsVerifierTranscript::<NoFailGrind<RecCh>, Val, Challenge>::new(ch_pcs, PcsShape::from_claims(&fri_params, &claims));
        let _ = pcs_tx.claimed_openings(&claims);
        let _ = pcs_tx.batch_phase(Some(Val::ZERO));
        pcs_tx.delegate(|ch_fri| {
            let mut fri_tx = FriVerifierTranscript::<NoFailGrind<RecCh>, Val, Challenge>::new(
                ch_fri,
                FriShape::with_schedule(&fri_params, log_arities, EXPECTED_INNER_MERKLE_DEPTH),
            );
            let _ = fri_tx.commit_rounds(&vec![dummy_cap.clone(); 4], &vec![Val::ZERO; 4]);
            let _ = fri_tx.query_phase(&[Challenge::ZERO], Some(Val::ZERO));
            fri_tx.finish();
        });
        pcs_tx.finish();
    });
    stark_tx.finish();

    let raw = rec_log.lock().expect("template lock").clone();
    if raw.len() != SPONGE_NUM_STEPS { return Err(LedgerError::InvalidStarkProof); }
    let mut prev = [Val::ZERO; W];
    let mut out = Vec::with_capacity(SPONGE_NUM_STEPS);
    for (idx, (before, after)) in raw.iter().enumerate() {
        let num_absorbed = if *before == prev {
            0u8
        } else {
            let diff = (before[SPONGE_RATE] - prev[SPONGE_RATE]).as_canonical_u32();
            if diff == 0 || diff > SPONGE_RATE as u32 { return Err(LedgerError::InvalidStarkProof); }
            diff as u8
        };
        let mut pinned = [None; SPONGE_RATE];
        for j in 0..SPONGE_RATE {
            pinned[j] = if j >= usize::from(num_absorbed) {
                if num_absorbed > 0 { Some(Val::ZERO) } else { None }
            } else {
                Some(before[j])
            };
        }
        match idx {
            4 => (3..11).for_each(|j| pinned[j] = None),
            7 => (0..16).for_each(|j| pinned[j] = None),
            13 => (11..16).for_each(|j| pinned[j] = None),
            14..=136 => (0..16).for_each(|j| pinned[j] = None),
            137 => (0..8).for_each(|j| pinned[j] = None),
            141 => (11..16).for_each(|j| pinned[j] = None),
            142 => (0..3).for_each(|j| pinned[j] = None),
            143..=145 => (0..8).for_each(|j| pinned[j] = None),
            146 => (0..6).for_each(|j| pinned[j] = None),
            _ => {}
        }
        out.push(SpongeTemplateStep { num_absorbed, pinned });
        prev = *after;
    }
    out.try_into().map_err(|_| LedgerError::InvalidStarkProof)
}

// =============================================================================
// 4. InnerVerifierAir Exact Layout (2^14 = 16,384 rows, strictly log_q == 2!)
// =============================================================================

const R_STMT: usize = 0; // 10 rows (2 perms)
const R_SPONGE_1: usize = 10; // 65 rows (13 perms: steps 0..13)
const R_SPONGE_2: usize = 75; // 625 rows (125 perms: steps 13..138)
const R_OPEN_BIND: usize = 700; // 625 rows (125 perms: steps 13..138 replay)
const R_SPONGE_3: usize = 1_325; // 50 rows (10 perms: steps 138..148)
const R_MMCS: usize = 1_375; // 26 * 532 = 13,832 rows
const MMCS_ROWS_PER_QUERY: usize = 532;
pub(crate) const R_OOD: usize = 15_207; // 625 rows (125 perms: steps 13..138 replay)
pub(crate) const R_PER: usize = 15_832; // 512 rows (barycentric periodic pass)
const R_BATCH_POW: usize = 16_344;
const R_QUERY_POW: usize = 16_345;
const R_ZH: usize = 16_346;
const R_SEL_CHECK: usize = 16_347;
const R_ZPS_START: usize = 16_348; // 8 rows: 16348..16356
pub(crate) const R_FINAL_OOD: usize = 16_356;
pub(crate) const R_AUX_POWS: usize = 16_357; // verifies pcs_alpha^153 and alpha^258, alpha^324, alpha^444, alpha^21
pub(crate) const R_AUX_POWS2: usize = 16_358; // verifies alpha_inv^2/^15, alpha^396/^348/^282/^443/^395, s8_apow
const R_FOLD_0: usize = 16_359; // 10 rows (2 perms): fold(d0, d1) in slot 1, fold(d2, d3_or_empty) in slot 3
const R_FOLD_1: usize = 16_369; // 10 rows (2 perms): fold(node_01, node_23) in slot 3 when K == 4

const _: () = assert!(R_MMCS + BATCH_FRI_NUM_QUERIES * MMCS_ROWS_PER_QUERY == R_OOD);
const _: () = assert!(R_OOD + 625 == R_PER);
const _: () = assert!(R_PER + 512 == R_BATCH_POW);
const _: () = assert!(R_AUX_POWS2 + 1 == R_FOLD_0);
const _: () = assert!(R_FOLD_1 + 10 <= EXPECTED_INNER_VERIFIER_TRACE_HEIGHT);

const QO_BITS: usize = 0;
const QO_PTS: usize = 1;
const QO_T0: usize = 2; // 80 rows (1 leaf + 15 merkle)
const QO_T1: usize = 82; // 125 rows (10 leaf + 15 merkle)
const QO_T2: usize = 207; // 110 rows (7 leaf + 15 merkle)
const QO_RO: usize = 317; // 1 row
const QO_T3: usize = 318; // 76 rows (3 leaf + 12 merkle + 1 fold)
const QO_T4: usize = 394; // 61 rows (3 leaf + 9 merkle + 1 fold)
const QO_T5: usize = 455; // 46 rows (3 leaf + 6 merkle + 1 fold)
const QO_T6: usize = 501; // 31 rows (1 leaf + 5 merkle + 1 fold)
const _: () = assert!(QO_T6 + 31 == MMCS_ROWS_PER_QUERY);

// Exact main trace columns (`INNER_VERIFIER_WIDTH`):
pub(crate) const C_ST: usize = 0; // [24]
const C_AX3: usize = 24; // [24]
const C_AP: usize = 48; // [24]
const C_BX3: usize = 72; // [24]
const C_BX6: usize = 96; // [24]
const C_S_PREV: usize = P_COLS; // [24] 120..144
pub(crate) const C_RATE: usize = 144; // [16] 144..160

// Persistent cryptographic registers (0..225):
pub(crate) const C_ALPHA: usize = 160; // [5]
const C_ZETA: usize = 165; // [5]
const C_BATCH_POW_OUT: usize = 170; // [1]
const C_QUERY_POW_OUT: usize = 171; // [1]
const C_S_OPEN_PRE: usize = 172; // [24]
const C_S_OPEN_POST: usize = 196; // [24]
const C_PCS_ALPHA_P: usize = 220; // [5] persistent pcs_alpha (for R_AUX_POWS check!)
const C_PCS_A153: usize = 225; // [5] pcs_alpha^153 (verified on R_AUX_POWS!)
const C_SUM_Z_CURR: usize = 230; // [5]
const C_SUM_Z_NEXT: usize = 235; // [5]

// Phase-shared region (`240..`):
// (A) Live during SPONGE..MMCS:
const C_ROOTS: usize = 240; // [56] 240..296
const C_FRI_BETAS: usize = 296; // [20] 296..316
const C_FINAL_POLY: usize = 316; // [5]
const C_Q_IDX: usize = 321; // [26] 321..347
const C_CUR_RO: usize = 347; // [5]
const C_SUM_X_CURR: usize = 352; // [5]
const C_SUM_X_NEXT: usize = 357; // [5]
const C_SUM_X_T1_BASE: usize = 362; // [5]
const C_SUM_X_T1_END: usize = 367; // [5]
const C_PCS_POW_C: usize = 372; // [5]
const C_CUR_IDX: usize = 377; // [1]
const C_CUR_DOM_IDX: usize = 378; // [1]
const C_IS_RIGHT: usize = 379; // [1]
const C_XQ: usize = 380; // [1]
const C_FRI_S: usize = 381; // [4] 381..385
const C_FRI_BUF: usize = 385; // [40] 385..425
const C_OPEN_PA: usize = 425; // [5] p_c * pcs_alpha
const C_OPEN_RVAL: usize = 430; // [4] staged RATE[ph*4 + sl]
const C_OPEN_W: usize = 434; // [20] staged basis/power weights for slots 0..4
const C_OPEN_ADD_C: usize = 454; // [5] staged sum_curr increment
const C_OPEN_ADD_N: usize = 459; // [5] staged sum_next increment
const C_MMCS_PA: usize = 464; // [20] staged ps[sl] * pcs_alpha for MMCS leaf rows
const C_MMCS_END: usize = 484;

// (B) Live during OOD_REPLAY -> R_PER -> R_AUX_POWS2 (reuses 240..!):
pub(crate) const C_OOD_A: usize = 240; // [120] 240..360 (st -> ap -> mid -> full_out; 280..360 reused for next_side[0..16])
pub(crate) const C_OOD_B: usize = 360; // [120] 360..480 (p_cur -> next.C_ST)
pub(crate) const C_OOD_SIDE: usize = 480; // [130] 480..610 (y3[24]; local C_A[8], C_B[8], C_C[6], C_ACC[4])
pub(crate) const C_OOD_NS_HEAD: usize = C_OOD_A + 40; // [80] next.C_A[8], next.C_B[8]
pub(crate) const C_OOD_NS_TAIL: usize = 610; // [30] next.C_C[0..2], next.C_ACC[0..4]
pub(crate) const C_OOD_PH: usize = 640; // [25] claimed ph0..ph4
pub(crate) const C_OOD_CLAIMS: usize = 665; // [45] nx_merk_lvl, w_active, ev_bind_out, ev_check_root, stmt8_bind, stmt8_root, z_h, is_first, is_trans
pub(crate) const C_OOD_Q_ZETA: usize = 710; // [5] Q(zeta)
pub(crate) const C_OOD_ZPS: usize = 715; // [40] zps[0..8]
pub(crate) const C_OOD_CUR_EF: usize = 755; // [5] EF5 completed stream element
pub(crate) const C_OOD_CONST_C: usize = 760; // [5] constant + unfactored terms
pub(crate) const C_OOD_EV_ACC: usize = 765; // [15] acc_full, acc_full_ch, acc_ph2
pub(crate) const C_OOD_EV_ACC2: usize = 780; // [15] acc_ph2_ch, range_bool, range_sum
pub(crate) const C_OOD_ALPHA_INV: usize = 795; // [5]
pub(crate) const C_OOD_ALPHA_POW: usize = 800; // [5]
pub(crate) const C_OOD_TMP: usize = 805; // [15]
pub(crate) const C_OOD_Q_CUR: usize = 820; // [5]
pub(crate) const C_OOD_COEFF_STASH: usize = 825; // [100] 18 linear pcol buckets + COEFF_BO + COEFF_CR
pub(crate) const C_OOD_ALPHA_21: usize = 925; // [5]
pub(crate) const C_OOD_ALPHA_2: usize = 930; // [5]
pub(crate) const C_OOD_ALPHA_258: usize = 935; // [5]
pub(crate) const C_OOD_ALPHA_324: usize = 940; // [5]
pub(crate) const C_OOD_ALPHA_444: usize = 945; // [5]
pub(crate) const C_OOD_ALPHA_P_AUX: usize = 950; // [5]
pub(crate) const C_OOD_EF_PART: usize = 955; // [5] (reused as C_CUR_IDX_SAVED during MMCS trees 3..6!)
const C_CUR_IDX_SAVED: usize = 955; // [1]
pub(crate) const C_OOD_P_X3: usize = 960; // [5]
pub(crate) const C_OOD_TMP2: usize = 965; // [10]
pub(crate) const C_OOD_EXT: usize = 975; // [120]
pub(crate) const C_OOD_A_INV2: usize = 1095; // [5]
pub(crate) const C_OOD_A_INV15: usize = 1100; // [5]
pub(crate) const C_OOD_ALPHA_396: usize = 1105; // [5]
pub(crate) const C_OOD_ALPHA_348: usize = 1110; // [5]
pub(crate) const C_OOD_ALPHA_282: usize = 1115; // [5]
pub(crate) const C_OOD_S8_APOW: usize = 1120; // [40]
pub(crate) const C_OOD_ALPHA_443: usize = 1160; // [5]
pub(crate) const C_OOD_ALPHA_395: usize = 1165; // [5]
pub(crate) const C_OOD_APOW_N: usize = 1170; // [5]
pub(crate) const C_OOD_FO_TAIL: usize = 1175; // [80] preserves full_out[8..24] across LOAD_NS_H for P38_N2_SETUP
// Dedicated persistent multi-leaf binary Merkle folding stash (24 cols: 1255..1279):
const C_FOLD_LEFT: usize = 1255; // [8] stashed leaf_digest[0] (slots 0..1) and leaf_digest[2] (slots 2..3)
const C_FOLD_RIGHT: usize = 1263; // [8] stashed leaf_digest[1] (slot 1) and leaf_digest[3] (slot 3 when N == 4)
const C_FOLD_NODE01: usize = 1271; // [8] stashed node_01 = fold(d0, d1) across slots 1..3 when K == 4
/// Total main trace width of `InnerVerifierAir`.
pub const INNER_VERIFIER_WIDTH: usize = 1279;

// In `R_PER` (15832..16344), `240..640` (400 cols) are free for accumulators & work!
pub(crate) const C_PER_COEFFS: usize = 240; // [18][5] = 90 cols (240..330)
pub(crate) const C_PER_COEFF_BO: usize = 330; // [5]
pub(crate) const C_PER_COEFF_CR: usize = 335; // [5]
pub(crate) const C_PER_DUMMY: usize = 340; // [5]
const C_PER_ACC_PH: usize = 345; // [25] 345..370
pub(crate) const C_PER_ACC_MISC: usize = 370; // [35] nx_merk_lvl, w_active, ev_bind_out, ev_check_root, stmt8_bind, stmt8_root, acc_c
pub(crate) const C_PER_WORK: usize = 405; // [20] diff_inv, w_i, t_dot_lin, t_dot_s8
pub(crate) const C_PER_STASH_FINAL: usize = 425; // [25] staged products for R_FINAL_OOD
const C_PER_END: usize = 450;

const _: () = assert!(C_MMCS_END <= INNER_VERIFIER_WIDTH);
const _: () = assert!(C_PER_END <= C_OOD_PH);
const _: () = assert!(C_OOD_FO_TAIL + 80 == C_FOLD_LEFT);
const _: () = assert!(C_FOLD_NODE01 + 8 == INNER_VERIFIER_WIDTH);

// Periodic columns (compact fixed schedule independent of inner proof!):
pub(crate) const PP_PH: usize = 0; // [5]
const PP_IS_INIT: usize = 5;
const PP_SPONGE_STEP0: usize = 6;
const PP_DUPLEX_LEN: usize = 7;
pub(crate) const PP_ABS_MASK: usize = 8; // [16] reused in R_PER for ph0..4, nx_merk_lvl, ev_bind_out, ev_check_root, stmt8[0..8]!
const PP_CHAIN_PREV: usize = 24;
pub(crate) const PP_PIN_MASK: usize = 25; // [16] reused in R_PER for PER_LINEAR_PCOLS[0..16]!
pub(crate) const PP_PIN_VAL: usize = 41; // [16] reused in R_PER for PER_LINEAR_PCOLS[16..18] + ...!
const PP_MERKLE_STEP0: usize = 57;
const PP_MERKLE_CHAIN: usize = 58;
const PP_MERKLE_LAST: usize = 59;
const PP_STMT_CHECK: usize = 60;
const PP_SAVE_CAP_TRACE: usize = 61;
const PP_SAVE_CAP_QR: usize = 62;
const PP_SAVE_ALPHA: usize = 63;
const PP_SAVE_ZETA: usize = 64;
const PP_SAVE_OPEN_PRE: usize = 65;
const PP_SAVE_OPEN_POST: usize = 66;
const PP_LOAD_OPEN_PRE: usize = 67;
const PP_CHECK_OPEN_POST: usize = 68;
const PP_LOAD_OPEN_POST: usize = 69;
const PP_SAVE_FRI0_A: usize = 70;
const PP_SAVE_FRI_CAP: usize = 71; // [4] ph0 of steps 142..=145
const PP_SAVE_FRI_BETA: usize = 75; // [4] ph4 of steps 142..=145
const PP_SAVE_FIN: usize = 79; // ph0 of step 146
const PP_SAVE_Q0: usize = 80; // ph4 of step 146
const PP_SAVE_Q1: usize = 81; // ph4 of step 147
const PP_Q_BITS: usize = 82;
const PP_Q_PTS: usize = 83;
const PP_Q_LOAD: usize = 84; // [26] one-hot query load on QO_BITS (84..110)
const PP_LOAD_Q_IDX: usize = 110;
const PP_RO_CALC: usize = 111;
const PP_FRI_FOLD: usize = 112; // [4]
const PP_TREE_ROOT_CHK: usize = 116; // [7]
const PP_HOLD_OPEN_REGS: usize = 123;
const PP_HOLD_MMCS_REGS: usize = 124;
const PP_HOLD_RO_REGS: usize = 125;
const PP_HOLD_RATE_5: usize = 126;
const PP_HOLD_SUM_Z: usize = 127;
const PP_HOLD_SUM_X: usize = 128;
const PP_INIT_SUM_Z: usize = 129;
const PP_INIT_SUM_X: usize = 130;
const PP_MMCS_T1_INIT: usize = 131;
const PP_MMCS_T1_END: usize = 132;
pub(crate) const PP_HOLD_PER: usize = 133;
pub(crate) const PP_PER_ROW: usize = 134;
pub(crate) const PP_PER_FIRST: usize = 135;
pub(crate) const PP_PER_LAST: usize = 136;
pub(crate) const PP_PER_STEP: usize = 137;
const PP_PER_ACTIVE: usize = 138;
const PP_PER_G: usize = 139;
const PP_POW_BATCH: usize = 140;
const PP_POW_QUERY: usize = 141;
const PP_ZH_ROW: usize = 142;
const PP_SEL_ROW: usize = 143;
const PP_ZPS_ROW: usize = 144;
const PP_ZPS_IDX: usize = 145; // [8]
pub(crate) const PP_FINAL_OOD: usize = 153;
const PP_AUX_POWS: usize = 154;
const PP_STREAM_CURR: usize = 155; // [4]
const PP_STREAM_NEXT: usize = 159; // [4]
const PP_STREAM_B: usize = 163; // [5]
const PP_STREAM_STEP_ROW: usize = 168;
const PP_STREAM_ADV: usize = 169;
const PP_OPEN_PH4_HOLD: usize = 170;
const PP_MMCS_LEAF_CURR: usize = 171; // [4]
const PP_MMCS_LEAF_ROW: usize = 175;
const PP_MMCS_PH4_HOLD: usize = 176;
const PP_FRI_BUF_BLK: usize = 177; // [3]
const PP_FRI_BUF_HOLD: usize = 180;
const PP_OOD_HOLD_OUT: usize = 181;
const PP_OOD_BIND_ROW: usize = 182;
const PP_HOLD_PCS_P: usize = 183;
const PP_STREAM_S13_INIT: usize = 184;
const PP_HOLD_RO_VAL: usize = 185;
const PP_SUM_X_HOLD_ONLY: usize = 186;
pub(crate) const PP_AUX_POWS2: usize = 187;
const PP_FRI_IDX_LOAD: usize = fold_tree_ood::PP_OOD_END; // 295: on m_base of trees 3..6
const PP_FRI_IDX_HOLD: usize = fold_tree_ood::PP_OOD_END + 1; // 296: holds C_CUR_IDX_SAVED m_base..f_row
// Multi-leaf binary Merkle folding periodic selectors (10 cols, 100% verifier-controlled):
const PP_FOLD_SAVE_LEFT: usize = fold_tree_ood::PP_OOD_END + 2;
const PP_FOLD_SAVE_RIGHT: usize = fold_tree_ood::PP_OOD_END + 3;
const PP_FOLD_SAVE_N01: usize = fold_tree_ood::PP_OOD_END + 4;
const PP_FOLD_HOLD_LEFT: usize = fold_tree_ood::PP_OOD_END + 5;
const PP_FOLD_HOLD_RIGHT: usize = fold_tree_ood::PP_OOD_END + 6;
const PP_FOLD_HOLD_N01: usize = fold_tree_ood::PP_OOD_END + 7;
const PP_FOLD_LOAD_LEFT: usize = fold_tree_ood::PP_OOD_END + 8;
const PP_FOLD_LOAD_RIGHT: usize = fold_tree_ood::PP_OOD_END + 9;
const PP_FOLD_LOAD_N01: usize = fold_tree_ood::PP_OOD_END + 10;
const PP_FOLD_CHAIN_RIGHT: usize = fold_tree_ood::PP_OOD_END + 11;
const INNER_VERIFIER_NUM_PERIODIC: usize = fold_tree_ood::PP_OOD_END + 12;

pub(crate) const PER_LINEAR_PCOLS: [usize; 18] = [
    P_KEEP_A, P_KEEP_B, P_KEEP_DUMMY, P_KEEP_ACC,
    P_RG, P_RG + 1, P_RG + 2, P_RG + 3,
    P_NX_PK, P_NX_N1I, P_NX_N1O, P_NX_N2, P_NX_NF, P_NX_MERK_FIRST,
    P_EV_LOAD_A_OUT, P_NX_MERK, P_EV_SEED, P_EV_CONS,
];

/// Unified multi-leaf (`N in 1..=4`, `K = N.next_power_of_two() in {1, 2, 4}`)
/// `InnerVerifierAir` for `P3A4`.
///
/// Constructed ONLY from public `(network, statements)` — zero inner proof bytes
/// or prover-supplied claims ever enter `periodic`, and the real-vs-padded slot
/// schedule is 100% verifier-controlled.
pub struct InnerVerifierAir {
    pub network: LedgerNetwork,
    pub statements: Vec<PrivateTransferStatement>,
    pub num_real_leaves: usize,
    pub num_slots: usize,
    pub periodic: Vec<Vec<Val>>,
}

impl InnerVerifierAir {
    /// Construct a single-leaf (`N = 1, K = 1`) `InnerVerifierAir`.
    pub fn new(
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
    ) -> Result<Self, LedgerError> {
        Self::new_batch(network, std::slice::from_ref(statement))
    }

    /// Construct a multi-leaf (`N in 1..=4`, `K = N.next_power_of_two()`) `InnerVerifierAir`.
    pub fn new_batch(
        network: LedgerNetwork,
        statements: &[PrivateTransferStatement],
    ) -> Result<Self, LedgerError> {
        if !private_transfers_activated(network) {
            return Err(LedgerError::InvalidStarkProof);
        }
        let num_real_leaves = statements.len();
        let num_slots = expected_p3a4_slot_count(num_real_leaves)?;
        for stmt in statements {
            validate_statement_shape(stmt)?;
        }
        let periodic = build_inner_verifier_periodic_columns(network, statements)?;
        Ok(Self {
            network,
            statements: statements.to_vec(),
            num_real_leaves,
            num_slots,
            periodic,
        })
    }
}

impl BaseAir<Val> for InnerVerifierAir {
    fn width(&self) -> usize { INNER_VERIFIER_WIDTH }
    fn num_public_values(&self) -> usize { P3A4_PUBLIC_INPUTS_LEN }
    fn num_periodic_columns(&self) -> usize { INNER_VERIFIER_NUM_PERIODIC }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> { Cow::Borrowed(&self.periodic) }
}

fn opening_val_bucket(v_idx: usize) -> (bool, bool) {
    if v_idx < 815 || (1580..1980).contains(&v_idx) {
        (true, false)
    } else if (815..1580).contains(&v_idx) {
        (false, true)
    } else {
        (false, false)
    }
}

fn delta_contrib_words_v4(stmt: &PrivateTransferStatement) -> [Val; 4] {
    let be = crate::digest::split_u64_be(stmt.delta_amount);
    core::array::from_fn(|k| {
        let limb = be[3 - k];
        Val::new(match stmt.mode {
            PrivateDeltaMode::Shield => limb,
            PrivateDeltaMode::Unshield => if limb == 0 { 0 } else { BABY_BEAR_P - limb },
            PrivateDeltaMode::Transfer => 0,
        })
    })
}

fn build_single_slot_periodic_columns(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    pi_inner: &[u32; BATCH_PUBLIC_INPUTS_LEN],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let h = EXPECTED_INNER_VERIFIER_TRACE_HEIGHT;
    let mut cols = vec![vec![Val::ZERO; h]; INNER_VERIFIER_NUM_PERIODIC];
    let tpl = p3i3_sponge_template(network, statement)?;

    let mark_perm = |cols: &mut Vec<Vec<Val>>, r: usize, chain_prev: bool| {
        for ph in 0..5 { cols[PP_PH + ph][r + ph] = Val::ONE; }
        if chain_prev { cols[PP_CHAIN_PREV][r + 4] = Val::ONE; }
    };
    let mark_duplex = |cols: &mut Vec<Vec<Val>>, r: usize, step: &SpongeTemplateStep, chain_prev: bool, hold_rate: bool| {
        mark_perm(cols, r, chain_prev);
        cols[PP_SPONGE_STEP0][r] = Val::ONE;
        cols[PP_DUPLEX_LEN][r] = Val::from_u8(step.num_absorbed);
        for j in 0..SPONGE_RATE {
            if step.num_absorbed > 0 { cols[PP_ABS_MASK + j][r] = Val::ONE; }
            if let Some(v) = step.pinned[j] {
                cols[PP_PIN_MASK + j][r] = Val::ONE;
                cols[PP_PIN_VAL + j][r] = v;
            }
        }
        if hold_rate {
            for ph in 0..4 { cols[PP_HOLD_RATE_5][r + ph] = Val::ONE; }
        }
    };

    // 1. STMT_DIGEST (rows 0..10).
    let mut stmt_pre = [Val::ZERO; 25];
    stmt_pre[0] = Val::new(PROTO_V4_0);
    stmt_pre[1] = Val::new(PROTO_V4_1);
    stmt_pre[2] = Val::new(STMT_LEAF_TAG);
    for (i, &w) in pi_inner.iter().enumerate() { stmt_pre[3 + i] = Val::new(w); }
    cols[PP_IS_INIT][R_STMT] = Val::ONE;
    for blk in 0..2usize {
        let r = R_STMT + blk * 5;
        mark_perm(&mut cols, r, blk == 0);
        cols[PP_SPONGE_STEP0][r] = Val::ONE;
        let start = blk * 16;
        let take = (stmt_pre.len() - start).min(16);
        for j in 0..take {
            cols[PP_ABS_MASK + j][r] = Val::ONE;
            cols[PP_PIN_MASK + j][r] = Val::ONE;
            cols[PP_PIN_VAL + j][r] = stmt_pre[start + j];
        }
    }

    // 2. SPONGE_1 (rows 10..75, steps 0..13).
    cols[PP_IS_INIT][R_SPONGE_1] = Val::ONE;
    for s in 0..13usize {
        let r = R_SPONGE_1 + s * 5;
        mark_duplex(&mut cols, r, &tpl[s], true, false);
        if s == 4 { cols[PP_SAVE_CAP_TRACE][r] = Val::ONE; }
        if s == 6 { cols[PP_SAVE_ALPHA][r + 4] = Val::ONE; }
        if s == 7 {
            cols[PP_SAVE_CAP_QR][r] = Val::ONE;
            cols[PP_SAVE_ZETA][r + 4] = Val::ONE;
        }
        if s == 12 { cols[PP_SAVE_OPEN_PRE][r + 4] = Val::ONE; }
    }

    // 3. SPONGE_2 (rows 75..700, steps 13..138).
    for i in 0..125usize {
        let s = 13 + i;
        let r = R_SPONGE_2 + i * 5;
        mark_duplex(&mut cols, r, &tpl[s], i + 1 < 125, false);
        if s == 137 { cols[PP_SAVE_OPEN_POST][r + 4] = Val::ONE; }
    }

    // 4. OPEN_BIND (rows 700..1325, steps 13..138 replay + exact X-shift EF5 stream).
    cols[PP_LOAD_OPEN_PRE][R_OPEN_BIND] = Val::ONE;
    cols[PP_INIT_SUM_Z][R_OPEN_BIND] = Val::ONE;
    let mut b_cur = 0usize;
    for i in 0..125usize {
        let s = 13 + i;
        let r = R_OPEN_BIND + i * 5;
        mark_duplex(&mut cols, r, &tpl[s], i + 1 < 125, true);
        if s == 137 { cols[PP_CHECK_OPEN_POST][r + 4] = Val::ONE; }
        if i + 1 < 125 { cols[PP_OPEN_PH4_HOLD][r + 4] = Val::ONE; }
        for ph in 0..4usize {
            let rr = r + ph;
            cols[PP_STREAM_STEP_ROW][rr] = Val::ONE;
            if s == 13 && ph == 2 {
                cols[PP_STREAM_S13_INIT][rr] = Val::ONE;
                cols[PP_STREAM_CURR + 3][rr] = Val::ONE;
                b_cur = 1;
                continue;
            }
            cols[PP_STREAM_B + b_cur][rr] = Val::ONE;
            let mut active_cnt = 0usize;
            for sl in 0..4usize {
                let lane = ph * 4 + sl;
                let global_v = if s == 13 {
                    if lane >= 11 { Some(lane - 11) } else { None }
                } else if s <= 136 {
                    Some(5 + (s - 14) * 16 + lane)
                } else if lane < 7 {
                    Some(1973 + lane)
                } else {
                    None
                };
                if let Some(gv) = global_v {
                    active_cnt += 1;
                    let (is_c, is_n) = opening_val_bucket(gv);
                    if is_c { cols[PP_STREAM_CURR + sl][rr] = Val::ONE; }
                    if is_n { cols[PP_STREAM_NEXT + sl][rr] = Val::ONE; }
                }
            }
            if b_cur + active_cnt >= 5 {
                cols[PP_STREAM_ADV][rr] = Val::ONE;
            }
            b_cur = (b_cur + active_cnt) % 5;
        }
    }

    // 5. SPONGE_3 (rows 1325..1375, steps 138..148).
    cols[PP_LOAD_OPEN_POST][R_SPONGE_3] = Val::ONE;
    for i in 0..10usize {
        let s = 138 + i;
        let r = R_SPONGE_3 + i * 5;
        mark_duplex(&mut cols, r, &tpl[s], i + 1 < 10, false);
        match s {
            141 => cols[PP_SAVE_FRI0_A][r] = Val::ONE,
            142 => { cols[PP_SAVE_FRI_CAP][r] = Val::ONE; cols[PP_SAVE_FRI_BETA][r + 4] = Val::ONE; }
            143 => { cols[PP_SAVE_FRI_CAP + 1][r] = Val::ONE; cols[PP_SAVE_FRI_BETA + 1][r + 4] = Val::ONE; }
            144 => { cols[PP_SAVE_FRI_CAP + 2][r] = Val::ONE; cols[PP_SAVE_FRI_BETA + 2][r + 4] = Val::ONE; }
            145 => { cols[PP_SAVE_FRI_CAP + 3][r] = Val::ONE; cols[PP_SAVE_FRI_BETA + 3][r + 4] = Val::ONE; }
            146 => { cols[PP_SAVE_FIN][r] = Val::ONE; cols[PP_SAVE_Q0][r + 4] = Val::ONE; }
            147 => cols[PP_SAVE_Q1][r + 4] = Val::ONE,
            _ => {}
        }
    }

    // 6. MMCS_AND_FRI (26 queries × 532 rows).
    let tree_offsets = [QO_T0, QO_T1, QO_T2, QO_T3, QO_T4, QO_T5, QO_T6];
    for q in 0..BATCH_FRI_NUM_QUERIES {
        let base = R_MMCS + q * MMCS_ROWS_PER_QUERY;
        cols[PP_Q_BITS][base + QO_BITS] = Val::ONE;
        cols[PP_Q_LOAD + q][base + QO_BITS] = Val::ONE;
        cols[PP_Q_PTS][base + QO_PTS] = Val::ONE;
        cols[PP_INIT_SUM_X][base + QO_T0] = Val::ONE;
        cols[PP_MMCS_T1_INIT][base + QO_T1] = Val::ONE;
        cols[PP_MMCS_T1_END][base + QO_T2 - 1] = Val::ONE;
        cols[PP_RO_CALC][base + QO_RO] = Val::ONE;
        for r in base + QO_T0..base + QO_RO { cols[PP_HOLD_SUM_X][r] = Val::ONE; }
        for r in base + QO_PTS..base + MMCS_ROWS_PER_QUERY - 1 {
            cols[PP_HOLD_RO_REGS][r] = Val::ONE;
        }
        let fold_rows = [
            base + QO_T3 + (MMCS_LEAF_HASH_PERMS_PER_OPENING[3] + MMCS_TREE_DEPTHS[3]) * 5,
            base + QO_T4 + (MMCS_LEAF_HASH_PERMS_PER_OPENING[4] + MMCS_TREE_DEPTHS[4]) * 5,
            base + QO_T5 + (MMCS_LEAF_HASH_PERMS_PER_OPENING[5] + MMCS_TREE_DEPTHS[5]) * 5,
            base + QO_T6 + (MMCS_LEAF_HASH_PERMS_PER_OPENING[6] + MMCS_TREE_DEPTHS[6]) * 5,
        ];
        for r in base + QO_PTS..base + MMCS_ROWS_PER_QUERY - 1 {
            if r != base + QO_RO - 1 && !fold_rows.contains(&r) {
                cols[PP_HOLD_RO_VAL][r] = Val::ONE;
            }
        }
        cols[PP_SUM_X_HOLD_ONLY][base + QO_RO - 1] = Val::ONE;
        for tree_idx in 0..MMCS_NUM_TREES {
            let t_base = base + tree_offsets[tree_idx];
            let leaf_perms = MMCS_LEAF_HASH_PERMS_PER_OPENING[tree_idx];
            let depth = MMCS_TREE_DEPTHS[tree_idx];
            let pre_len = MMCS_LEAF_PREIMAGE_LENS[tree_idx];
            for blk in 0..leaf_perms {
                let r = t_base + blk * 5;
                mark_perm(&mut cols, r, blk + 1 < leaf_perms);
                cols[PP_SPONGE_STEP0][r] = Val::ONE;
                if blk == 0 { cols[PP_IS_INIT][r] = Val::ONE; }
                let start = blk * 16;
                let take = (pre_len - start).min(16);
                for j in 0..take { cols[PP_ABS_MASK + j][r] = Val::ONE; }
                for ph in 0..4 { cols[PP_HOLD_RATE_5][r + ph] = Val::ONE; }
                if tree_idx < 3 {
                    cols[PP_MMCS_PH4_HOLD][r + 4] = Val::ONE;
                    for ph in 0..4usize {
                        let rr = r + ph;
                        cols[PP_MMCS_LEAF_ROW][rr] = Val::ONE;
                        for sl in 0..4usize {
                            let idx = start + ph * 4 + sl;
                            if idx >= pre_len { continue; }
                            let is_data = match tree_idx {
                                0 => idx < 10,
                                1 => idx < 153,
                                2 => (idx % 14) < 10,
                                _ => false,
                            };
                            if is_data { cols[PP_MMCS_LEAF_CURR + sl][rr] = Val::ONE; }
                        }
                    }
                } else {
                    cols[PP_FRI_BUF_BLK + blk][r] = Val::ONE;
                }
            }
            let m_base = t_base + leaf_perms * 5;
            if tree_idx < 3 {
                cols[PP_LOAD_Q_IDX][m_base] = Val::ONE;
                for r in m_base..m_base + depth * 5 {
                    if !((tree_idx == 1 || tree_idx == 2) && r == m_base + depth * 5 - 1) {
                        cols[PP_MMCS_PH4_HOLD][r] = Val::ONE;
                    }
                }
            } else {
                for r in t_base..m_base + depth * 5 { cols[PP_FRI_BUF_HOLD][r] = Val::ONE; }
                cols[PP_FRI_IDX_LOAD][m_base] = Val::ONE;
                for r in m_base..m_base + depth * 5 {
                    cols[PP_FRI_IDX_HOLD][r] = Val::ONE;
                }
            }
            for lvl in 0..depth {
                let r = m_base + lvl * 5;
                mark_perm(&mut cols, r, false);
                cols[PP_MERKLE_STEP0][r] = Val::ONE;
                if lvl + 1 < depth {
                    cols[PP_MERKLE_CHAIN][r + 4] = Val::ONE;
                } else {
                    cols[PP_MERKLE_LAST][r + 4] = Val::ONE;
                    cols[PP_TREE_ROOT_CHK + tree_idx][r + 4] = Val::ONE;
                }
            }
            if tree_idx >= 3 {
                cols[PP_FRI_FOLD + (tree_idx - 3)][m_base + depth * 5] = Val::ONE;
            }
        }
    }

    // 7. OOD_REPLAY (rows 15207..15832).
    cols[PP_LOAD_OPEN_PRE][R_OOD] = Val::ONE;
    for i in 0..125usize {
        let s = 13 + i;
        let r = R_OOD + i * 5;
        mark_duplex(&mut cols, r, &tpl[s], i + 1 < 125, true);
        if s == 137 {
            cols[PP_CHECK_OPEN_POST][r + 4] = Val::ONE;
            cols[PP_OOD_BIND_ROW][r + 4] = Val::ONE;
        }
    }

    // 8. PERIODIC_AT_ZETA (rows 15832..16344, 512 rows).
    let config = inner_verifier_config();
    type InnerPcsT = <InnerConfig as StarkGenericConfig>::Pcs;
    let init_domain = <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(config.pcs(), 512);
    let g_base = init_domain.first_point();
    let g_step = init_domain.next_point(g_base).ok_or(LedgerError::InvalidStarkProof)? * g_base.inverse();
    let mut cur_g = g_base;
    let batch_pcols = build_batch_periodic_columns(network, std::slice::from_ref(statement))?;
    if batch_pcols.len() != BATCH_NUM_PERIODIC { return Err(LedgerError::InvalidStarkProof); }
    cols[PP_PER_FIRST][R_PER] = Val::ONE;
    cols[PP_PER_LAST][R_PER + 511] = Val::ONE;
    for i in 0..512usize {
        let r = R_PER + i;
        cols[PP_PER_ROW][r] = Val::ONE;
        if i < 511 { cols[PP_PER_STEP][r] = Val::ONE; }
        cols[PP_PER_G][r] = cur_g;
        if i < 276 { cols[PP_PER_ACTIVE][r] = Val::ONE; }
        for k in 0..5 { cols[PP_ABS_MASK + k][r] = batch_pcols[P_PH0 + k][i]; }
        cols[PP_ABS_MASK + 5][r] = batch_pcols[P_NX_MERK_LEVEL][i];
        cols[PP_ABS_MASK + 6][r] = batch_pcols[P_EV_BIND_OUT][i];
        cols[PP_ABS_MASK + 7][r] = batch_pcols[P_EV_CHECK_ROOT][i];
        for j in 0..8 { cols[PP_ABS_MASK + 8 + j][r] = batch_pcols[P_STMT8 + j][i]; }
        for k in 0..16 { cols[PP_PIN_MASK + k][r] = batch_pcols[PER_LINEAR_PCOLS[k]][i]; }
        cols[PP_PIN_VAL][r] = batch_pcols[PER_LINEAR_PCOLS[16]][i];
        cols[PP_PIN_VAL + 1][r] = batch_pcols[PER_LINEAR_PCOLS[17]][i];
        cur_g *= g_step;
    }

    // 9. Hold spans.
    for r in R_SPONGE_1..R_AUX_POWS2 {
        cols[PP_HOLD_OPEN_REGS][r] = Val::ONE;
        cols[PP_HOLD_PCS_P][r] = Val::ONE;
    }
    for r in R_SPONGE_1..R_OOD - 1 { cols[PP_HOLD_MMCS_REGS][r] = Val::ONE; }
    for r in R_OPEN_BIND + 625..R_OOD - 1 { cols[PP_HOLD_SUM_Z][r] = Val::ONE; }
    for r in R_PER + 512..R_FINAL_OOD { cols[PP_HOLD_PER][r] = Val::ONE; }
    for r in R_OOD..R_AUX_POWS2 { cols[PP_OOD_HOLD_OUT][r] = Val::ONE; }

    // 10. Final check rows (16344..16359).
    cols[PP_POW_BATCH][R_BATCH_POW] = Val::ONE;
    cols[PP_POW_QUERY][R_QUERY_POW] = Val::ONE;
    cols[PP_ZH_ROW][R_ZH] = Val::ONE;
    cols[PP_SEL_ROW][R_SEL_CHECK] = Val::ONE;
    for k in 0..8 {
        cols[PP_ZPS_ROW][R_ZPS_START + k] = Val::ONE;
        cols[PP_ZPS_IDX + k][R_ZPS_START + k] = Val::ONE;
    }
    cols[PP_FINAL_OOD][R_FINAL_OOD] = Val::ONE;
    cols[PP_AUX_POWS][R_AUX_POWS] = Val::ONE;
    cols[PP_AUX_POWS2][R_AUX_POWS2] = Val::ONE;

    // 11. OOD_REPLAY & P38 periodic schedule (including statement asset & delta constants).
    fold_tree_ood::fill_ood_periodic(&mut cols, 0, statement);

    Ok(cols)
}

enum FoldRightSrc {
    Reg(usize),
    PinEmpty,
    Chained,
}

fn build_inner_verifier_periodic_columns(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let num_real_leaves = statements.len();
    let num_slots = expected_p3a4_slot_count(num_real_leaves)?;
    let slot_h = EXPECTED_INNER_VERIFIER_TRACE_HEIGHT;
    let total_h = num_slots * slot_h;
    let mut cols = vec![vec![Val::ZERO; total_h]; INNER_VERIFIER_NUM_PERIODIC];

    // Real slots (`0..num_real_leaves`): full inner STARK verifier schedule.
    // Padded slot (`3` when `N = 3, K = 4`): ZERO inner verifier periodic flags.
    for (slot, statement) in statements.iter().enumerate() {
        let pi_inner = build_inner_public_inputs(network, statement)?;
        let slot_cols = build_single_slot_periodic_columns(network, statement, &pi_inner)?;
        let base = slot * slot_h;
        for (c, col) in slot_cols.iter().enumerate() {
            cols[c][base..base + slot_h].copy_from_slice(col);
        }
        if num_slots == 1 {
            cols[PP_STMT_CHECK][base + R_STMT + 9] = Val::ONE;
        } else if slot % 2 == 0 {
            cols[PP_FOLD_SAVE_LEFT][base + R_STMT + 9] = Val::ONE;
        } else {
            cols[PP_FOLD_SAVE_RIGHT][base + R_STMT + 9] = Val::ONE;
        }
    }

    // In-circuit binary Poseidon2 statement Merkle tree folding (`K in {2, 4}`).
    if num_slots >= 2 {
        let empty = empty_statement_node();
        let node_tag_pre = [
            Val::new(PROTO_V4_0),
            Val::new(PROTO_V4_1),
            Val::new(STMT_NODE_TAG),
            Val::ZERO,
            Val::ZERO,
            Val::ZERO,
            Val::ZERO,
            Val::ZERO,
        ];
        let mark_fold_pair = |cols: &mut Vec<Vec<Val>>, r0: usize, load_left_col: usize, right_src: FoldRightSrc| {
            // Perm 0 (`r0..r0+5`): absorb `left[0..8] || right[0..8]` from zero state.
            for ph in 0..5 { cols[PP_PH + ph][r0 + ph] = Val::ONE; }
            cols[PP_CHAIN_PREV][r0 + 4] = Val::ONE;
            cols[PP_IS_INIT][r0] = Val::ONE;
            cols[PP_SPONGE_STEP0][r0] = Val::ONE;
            for j in 0..16 { cols[PP_ABS_MASK + j][r0] = Val::ONE; }
            cols[load_left_col][r0] = Val::ONE;
            match right_src {
                FoldRightSrc::Reg(col) => cols[col][r0] = Val::ONE,
                FoldRightSrc::PinEmpty => {
                    for j in 0..8 {
                        cols[PP_PIN_MASK + 8 + j][r0] = Val::ONE;
                        cols[PP_PIN_VAL + 8 + j][r0] = empty[j];
                    }
                }
                FoldRightSrc::Chained => {}
            }
            // Perm 1 (`r0+5..r0+10`): absorb `[PROTO_V4_0, PROTO_V4_1, STMT_NODE_TAG, 0..0]` (8 words).
            let r1 = r0 + 5;
            for ph in 0..5 { cols[PP_PH + ph][r1 + ph] = Val::ONE; }
            cols[PP_SPONGE_STEP0][r1] = Val::ONE;
            for j in 0..8 {
                cols[PP_ABS_MASK + j][r1] = Val::ONE;
                cols[PP_PIN_MASK + j][r1] = Val::ONE;
                cols[PP_PIN_VAL + j][r1] = node_tag_pre[j];
            }
        };

        // Slot 1 tail (`r_s1`): fold `node_01 = fold(d0, d1)`.
        let r_s1 = slot_h + R_FOLD_0;
        for r in R_STMT + 9..r_s1 { cols[PP_FOLD_HOLD_LEFT][r] = Val::ONE; }
        for r in slot_h + R_STMT + 9..r_s1 { cols[PP_FOLD_HOLD_RIGHT][r] = Val::ONE; }
        mark_fold_pair(&mut cols, r_s1, PP_FOLD_LOAD_LEFT, FoldRightSrc::Reg(PP_FOLD_LOAD_RIGHT));

        if num_slots == 2 {
            cols[PP_STMT_CHECK][r_s1 + 9] = Val::ONE;
        } else {
            debug_assert_eq!(num_slots, 4);
            cols[PP_FOLD_SAVE_N01][r_s1 + 9] = Val::ONE;
            let r_s3_0 = 3 * slot_h + R_FOLD_0;
            let r_s3_1 = 3 * slot_h + R_FOLD_1;
            for r in r_s1 + 9..r_s3_1 { cols[PP_FOLD_HOLD_N01][r] = Val::ONE; }
            for r in 2 * slot_h + R_STMT + 9..r_s3_0 { cols[PP_FOLD_HOLD_LEFT][r] = Val::ONE; }
            if num_real_leaves == 4 {
                for r in 3 * slot_h + R_STMT + 9..r_s3_0 { cols[PP_FOLD_HOLD_RIGHT][r] = Val::ONE; }
                mark_fold_pair(&mut cols, r_s3_0, PP_FOLD_LOAD_LEFT, FoldRightSrc::Reg(PP_FOLD_LOAD_RIGHT));
            } else {
                debug_assert_eq!(num_real_leaves, 3);
                mark_fold_pair(&mut cols, r_s3_0, PP_FOLD_LOAD_LEFT, FoldRightSrc::PinEmpty);
            }
            // Chain `node_23` from `r_s3_0 + 9` into `C_RATE[8..16]` of `r_s3_1`.
            cols[PP_FOLD_CHAIN_RIGHT][r_s3_0 + 9] = Val::ONE;
            mark_fold_pair(&mut cols, r_s3_1, PP_FOLD_LOAD_N01, FoldRightSrc::Chained);
            cols[PP_STMT_CHECK][r_s3_1 + 9] = Val::ONE;
        }
    }

    // Compress each periodic column to its exact minimal power-of-two period dividing `total_h`.
    for col in &mut cols {
        while col.len() > 1 {
            let half = col.len() / 2;
            if col[..half] == col[half..] {
                col.truncate(half);
            } else {
                break;
            }
        }
    }

    Ok(cols)
}

type E<AB> = <AB as AirBuilder>::Expr;

fn assert_pow16<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    sel: E<AB>,
    word: E<AB>,
    bits: &[E<AB>; 15],
    t01: E<AB>,
    t23: E<AB>,
    t_all: E<AB>,
) {
    let mut q = E::<AB>::ZERO;
    let mut lo11 = E::<AB>::ZERO;
    for k in 0..15 {
        let b = bits[k].clone();
        builder.assert_zero(sel.clone() * b.clone() * (E::<AB>::ONE - b.clone()));
        q = q + b.clone() * E::<AB>::from_u32(1u32 << k);
        if k < 11 { lo11 = lo11 + b; }
    }
    builder.assert_zero(sel.clone() * (word - q * E::<AB>::from_u32(65_536)));
    builder.assert_zero(sel.clone() * (t01.clone() - bits[14].clone() * bits[13].clone()));
    builder.assert_zero(sel.clone() * (t23.clone() - bits[12].clone() * bits[11].clone()));
    builder.assert_zero(sel.clone() * (t_all.clone() - t01 * t23));
    builder.assert_zero(sel * t_all * lo11);
}

pub(crate) fn ext5_mul_x_pow<E: PrimeCharacteristicRing + Clone>(a: &[E; 5], b: usize) -> [E; 5] {
    let two = E::from_u32(2);
    let mut out: [E; 5] = core::array::from_fn(|_| E::ZERO);
    for i in 0..5 {
        let dst = i + b;
        if dst < 5 { out[dst] = a[i].clone(); } else { out[dst - 5] = two.clone() * a[i].clone(); }
    }
    out
}

impl<AB: AirBuilder<F = Val>> Air<AB> for InnerVerifierAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().iter().map(|x| x.dup()).collect();
        let next: Vec<AB::Var> = main.next_slice().iter().map(|x| x.dup()).collect();
        let pv: Vec<E<AB>> = builder.periodic_values().iter().map(|x| x.dup().into()).collect();
        let pis: Vec<E<AB>> = builder.public_values().iter().map(|x| x.dup().into()).collect();

        let v = |col: usize| -> E<AB> { local[col].dup().into() };
        let vn = |col: usize| -> E<AB> { next[col].dup().into() };
        let per = |col: usize| -> E<AB> { pv[col].clone() };
        let ef_at = |src: &[AB::Var], base: usize| -> [E<AB>; 5] {
            core::array::from_fn(|j| src[base + j].dup().into())
        };
        let one_ef: [E<AB>; 5] = [E::<AB>::ONE, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO];

        let constants = round_constants();
        let begin = constants.beginning_full_round_constants();
        let end = constants.ending_full_round_constants();
        let ph0 = per(PP_PH);
        let ph1 = per(PP_PH + 1);
        let ph2 = per(PP_PH + 2);
        let ph3 = per(PP_PH + 3);
        let ph4 = per(PP_PH + 4);

        // 1. Shared 5-row Poseidon2BabyBear<24> Engine (strictly degree <= 4).
        let is_full = ph0.clone() + ph1.clone() + ph3.clone() + ph4.clone();
        let is_full_chain = ph0.clone() + ph1.clone() + ph3.clone();
        let mut mid: [E<AB>; W] = core::array::from_fn(|j| v(C_AP + j));
        for j in 0..W {
            let rc_a = ph0.clone() * E::<AB>::from(begin[0][j])
                + ph1.clone() * E::<AB>::from(begin[2][j])
                + ph3.clone() * E::<AB>::from(end[0][j])
                + ph4.clone() * E::<AB>::from(end[2][j]);
            let x = v(C_ST + j) + rc_a;
            let x3 = v(C_AX3 + j);
            let ap = v(C_AP + j);
            builder.assert_zero(is_full.clone() * (x3.clone() - x.cube()));
            builder.assert_zero(is_full.clone() * (ap - x3.square() * x));
        }
        LinearLayers::external_linear_layer(&mut mid);
        let mut full_out: [E<AB>; W] = core::array::from_fn(|_| E::<AB>::ZERO);
        for j in 0..W {
            let rc_b = ph0.clone() * E::<AB>::from(begin[1][j])
                + ph1.clone() * E::<AB>::from(begin[3][j])
                + ph3.clone() * E::<AB>::from(end[1][j])
                + ph4.clone() * E::<AB>::from(end[3][j]);
            let y = mid[j].clone() + rc_b;
            let y3 = v(C_BX3 + j);
            let y6 = v(C_BX6 + j);
            builder.assert_zero(is_full.clone() * (y3.clone() - y.cube()));
            builder.assert_zero(is_full.clone() * (y6.clone() - y3.square()));
            full_out[j] = y6 * y;
        }
        LinearLayers::external_linear_layer(&mut full_out);
        for j in 0..W {
            builder.when_transition().assert_zero(is_full_chain.clone() * (vn(C_ST + j) - full_out[j].clone()));
        }
        let mut p_cur: [E<AB>; W] = core::array::from_fn(|j| v(C_ST + j));
        let partial_rc = constants.partial_round_constants();
        for r in 0..PARTIAL {
            let inp = p_cur[0].clone() + E::<AB>::from(partial_rc[r]);
            let x3 = v(C_AX3 + 2 * r);
            let post = v(C_AX3 + 2 * r + 1);
            builder.assert_zero(ph2.clone() * (x3.clone() - inp.cube()));
            builder.assert_zero(ph2.clone() * (post.clone() - x3.square() * inp));
            p_cur[0] = post;
            LinearLayers::internal_linear_layer(&mut p_cur);
        }
        for j in 0..W {
            builder.when_transition().assert_zero(ph2.clone() * (vn(C_ST + j) - p_cur[j].clone()));
        }

        // 2. Unified Sponge / PaddingFreeSponge / Merkle rules.
        let is_init = per(PP_IS_INIT);
        for j in 0..W { builder.assert_zero(is_init.clone() * v(C_S_PREV + j)); }
        let sp_step0 = per(PP_SPONGE_STEP0);
        for j in 0..SPONGE_RATE {
            builder.assert_zero(sp_step0.clone() * per(PP_PIN_MASK + j) * (v(C_RATE + j) - per(PP_PIN_VAL + j)));
        }
        let mut sp_in: [E<AB>; W] = core::array::from_fn(|j| {
            if j < SPONGE_RATE {
                let m = per(PP_ABS_MASK + j);
                m.clone() * v(C_RATE + j) + (E::<AB>::ONE - m) * v(C_S_PREV + j)
            } else if j == SPONGE_RATE {
                v(C_S_PREV + j) + per(PP_DUPLEX_LEN)
            } else {
                v(C_S_PREV + j)
            }
        });
        LinearLayers::external_linear_layer(&mut sp_in);
        for j in 0..W { builder.assert_zero(sp_step0.clone() * (v(C_ST + j) - sp_in[j].clone())); }
        let chain_prev = per(PP_CHAIN_PREV);
        for j in 0..W {
            builder.when_transition().assert_zero(chain_prev.clone() * (vn(C_S_PREV + j) - full_out[j].clone()));
        }
        let hold_rate = per(PP_HOLD_RATE_5);
        for j in 0..SPONGE_RATE {
            builder.when_transition().assert_zero(hold_rate.clone() * (vn(C_RATE + j) - v(C_RATE + j)));
        }
        let stmt_chk = per(PP_STMT_CHECK);
        let (dom_lo, dom_hi) = p3a4_domain_sep(self.network);
        builder.assert_zero(stmt_chk.clone() * (pis[0].clone() - E::<AB>::from_u32(PROTO_V4_0)));
        builder.assert_zero(stmt_chk.clone() * (pis[1].clone() - E::<AB>::from_u32(PROTO_V4_1)));
        builder.assert_zero(stmt_chk.clone() * (pis[2].clone() - E::<AB>::from_u32(u32::from(self.network.tag_byte()))));
        builder.assert_zero(stmt_chk.clone() * (pis[3].clone() - E::<AB>::from_u32(self.num_real_leaves as u32)));
        for j in 0..8 {
            builder.assert_zero(stmt_chk.clone() * (full_out[j].clone() - pis[4 + j].clone()));
        }
        builder.assert_zero(stmt_chk.clone() * (pis[12].clone() - E::<AB>::from_u32(u32::from(dom_lo))));
        builder.assert_zero(stmt_chk * (pis[13].clone() - E::<AB>::from_u32(u32::from(dom_hi))));

        // Multi-leaf binary statement Merkle folding captures, holds, and input loads (all degree <= 3!).
        let fold_save_l = per(PP_FOLD_SAVE_LEFT);
        let fold_save_r = per(PP_FOLD_SAVE_RIGHT);
        let fold_save_n01 = per(PP_FOLD_SAVE_N01);
        let fold_hold_l = per(PP_FOLD_HOLD_LEFT);
        let fold_hold_r = per(PP_FOLD_HOLD_RIGHT);
        let fold_hold_n01 = per(PP_FOLD_HOLD_N01);
        let fold_load_l = per(PP_FOLD_LOAD_LEFT);
        let fold_load_r = per(PP_FOLD_LOAD_RIGHT);
        let fold_load_n01 = per(PP_FOLD_LOAD_N01);
        let fold_chain_r = per(PP_FOLD_CHAIN_RIGHT);
        for j in 0..8 {
            builder.assert_zero(fold_save_l.clone() * (v(C_FOLD_LEFT + j) - full_out[j].clone()));
            builder.assert_zero(fold_save_r.clone() * (v(C_FOLD_RIGHT + j) - full_out[j].clone()));
            builder.assert_zero(fold_save_n01.clone() * (v(C_FOLD_NODE01 + j) - full_out[j].clone()));
            builder.when_transition().assert_zero(fold_hold_l.clone() * (vn(C_FOLD_LEFT + j) - v(C_FOLD_LEFT + j)));
            builder.when_transition().assert_zero(fold_hold_r.clone() * (vn(C_FOLD_RIGHT + j) - v(C_FOLD_RIGHT + j)));
            builder.when_transition().assert_zero(fold_hold_n01.clone() * (vn(C_FOLD_NODE01 + j) - v(C_FOLD_NODE01 + j)));
            builder.assert_zero(fold_load_l.clone() * (v(C_RATE + j) - v(C_FOLD_LEFT + j)));
            builder.assert_zero(fold_load_r.clone() * (v(C_RATE + 8 + j) - v(C_FOLD_RIGHT + j)));
            builder.assert_zero(fold_load_n01.clone() * (v(C_RATE + j) - v(C_FOLD_NODE01 + j)));
            builder.when_transition().assert_zero(fold_chain_r.clone() * (vn(C_RATE + 8 + j) - full_out[j].clone()));
        }

        // Merkle `TruncatedPermutation` + positional `CUR_IDX == 2*next + is_right`.
        let mk_step0 = per(PP_MERKLE_STEP0);
        let is_right = v(C_IS_RIGHT);
        builder.assert_zero(mk_step0.clone() * is_right.clone() * (E::<AB>::ONE - is_right.clone()));
        let one_minus_r = E::<AB>::ONE - is_right.clone();
        let mut mk_in: [E<AB>; W] = core::array::from_fn(|j| {
            if j < 8 {
                is_right.clone() * v(C_RATE + 8 + j) + one_minus_r.clone() * v(C_RATE + j)
            } else if j < 16 {
                let jj = j - 8;
                is_right.clone() * v(C_RATE + jj) + one_minus_r.clone() * v(C_RATE + 8 + jj)
            } else {
                E::<AB>::ZERO
            }
        });
        LinearLayers::external_linear_layer(&mut mk_in);
        for j in 0..W { builder.assert_zero(mk_step0.clone() * (v(C_ST + j) - mk_in[j].clone())); }
        builder.assert_zero(per(PP_LOAD_Q_IDX) * (v(C_CUR_IDX) - v(C_CUR_DOM_IDX)));
        let mk_chain = per(PP_MERKLE_CHAIN);
        let mk_last = per(PP_MERKLE_LAST);
        builder.when_transition().assert_zero(
            mk_chain.clone() * (v(C_CUR_IDX) - (vn(C_CUR_IDX) + vn(C_CUR_IDX) + is_right.clone())),
        );
        for j in 0..8 {
            builder.when_transition().assert_zero(mk_chain.clone() * (vn(C_RATE + j) - full_out[j].clone()));
        }
        builder.assert_zero(mk_last.clone() * (v(C_CUR_IDX) - is_right));
        for t in 0..MMCS_NUM_TREES {
            let sel = per(PP_TREE_ROOT_CHK + t);
            for j in 0..8 {
                builder.assert_zero(sel.clone() * (full_out[j].clone() - v(C_ROOTS + t * 8 + j)));
            }
        }

        // 3. Sponge Captures (all single-factor flags -> strictly deg <= 3!).
        for j in 0..8 {
            builder.assert_zero(per(PP_SAVE_CAP_TRACE) * (v(C_ROOTS + 8 + j) - v(C_RATE + 3 + j)));
            builder.assert_zero(per(PP_SAVE_CAP_QR) * (v(C_ROOTS + 16 + j) - v(C_RATE + j)));
            builder.assert_zero(per(PP_SAVE_CAP_QR) * (v(C_ROOTS + j) - v(C_RATE + 8 + j)));
        }
        for j in 0..5 {
            builder.assert_zero(per(PP_SAVE_ALPHA) * (v(C_ALPHA + j) - full_out[15 - j].clone()));
            builder.assert_zero(per(PP_SAVE_ZETA) * (v(C_ZETA + j) - full_out[15 - j].clone()));
        }
        for j in 0..W {
            builder.assert_zero(per(PP_SAVE_OPEN_PRE) * (v(C_S_OPEN_PRE + j) - full_out[j].clone()));
            builder.assert_zero(per(PP_SAVE_OPEN_POST) * (v(C_S_OPEN_POST + j) - full_out[j].clone()));
            builder.assert_zero(per(PP_LOAD_OPEN_PRE) * (v(C_S_PREV + j) - v(C_S_OPEN_PRE + j)));
            builder.assert_zero(per(PP_CHECK_OPEN_POST) * (full_out[j].clone() - v(C_S_OPEN_POST + j)));
            builder.assert_zero(per(PP_LOAD_OPEN_POST) * (v(C_S_PREV + j) - v(C_S_OPEN_POST + j)));
        }
        for j in 0..5 {
            builder.assert_zero(per(PP_SAVE_OPEN_POST) * (v(C_PCS_ALPHA_P + j) - full_out[14 - j].clone()));
        }
        builder.assert_zero(per(PP_SAVE_OPEN_POST) * (v(C_BATCH_POW_OUT) - full_out[15].clone()));
        for j in 0..5 {
            builder.assert_zero(per(PP_SAVE_FRI0_A) * (v(C_ROOTS + 24 + j) - v(C_RATE + 11 + j)));
        }
        for j in 0..3 {
            builder.assert_zero(per(PP_SAVE_FRI_CAP) * (v(C_ROOTS + 29 + j) - v(C_RATE + j)));
        }
        for j in 0..5 {
            builder.assert_zero(per(PP_SAVE_FRI_BETA) * (v(C_FRI_BETAS + j) - full_out[15 - j].clone()));
        }
        for idx in 1..4usize {
            let fc = per(PP_SAVE_FRI_CAP + idx);
            let fb = per(PP_SAVE_FRI_BETA + idx);
            for j in 0..8 {
                builder.assert_zero(fc.clone() * (v(C_ROOTS + (3 + idx) * 8 + j) - v(C_RATE + j)));
            }
            for j in 0..5 {
                builder.assert_zero(fb.clone() * (v(C_FRI_BETAS + idx * 5 + j) - full_out[15 - j].clone()));
            }
        }
        for j in 0..5 {
            builder.assert_zero(per(PP_SAVE_FIN) * (v(C_FINAL_POLY + j) - v(C_RATE + j)));
        }
        builder.assert_zero(per(PP_SAVE_Q0) * (v(C_QUERY_POW_OUT) - full_out[15].clone()));
        for j in 0..15 {
            builder.assert_zero(per(PP_SAVE_Q0) * (v(C_Q_IDX + j) - full_out[14 - j].clone()));
        }
        for j in 0..11 {
            builder.assert_zero(per(PP_SAVE_Q1) * (v(C_Q_IDX + 15 + j) - full_out[15 - j].clone()));
        }

        // Canonical 15-bit PoW checks (`word == q * 65536`, `q <= 0x7800`).
        let bp_bits: [E<AB>; 15] = core::array::from_fn(|k| v(C_ST + k));
        assert_pow16(builder, per(PP_POW_BATCH), v(C_BATCH_POW_OUT), &bp_bits, v(C_ST + 15), v(C_ST + 16), v(C_ST + 17));
        let qp_bits: [E<AB>; 15] = core::array::from_fn(|k| v(C_ST + k));
        assert_pow16(builder, per(PP_POW_QUERY), v(C_QUERY_POW_OUT), &qp_bits, v(C_ST + 15), v(C_ST + 16), v(C_ST + 17));

        // 4. OPEN_BIND: exact X-shift EF5 stream accumulating `C_SUM_Z_CURR` & `C_SUM_Z_NEXT`!
        let pcs_a = ef_at(&local, C_PCS_ALPHA_P);
        let init_sz = per(PP_INIT_SUM_Z);
        for j in 0..5 {
            builder.assert_zero(init_sz.clone() * v(C_SUM_Z_CURR + j));
            builder.assert_zero(init_sz.clone() * v(C_SUM_Z_NEXT + j));
            builder.assert_zero(init_sz.clone() * (v(C_PCS_POW_C + j) - one_ef[j].clone()));
        }
        let st_row = per(PP_STREAM_STEP_ROW);
        let p_c = ef_at(&local, C_PCS_POW_C);
        let pa = ef_at(&local, C_OPEN_PA);
        let pa_prod = ext5_mul(&p_c, &pcs_a);
        for j in 0..5 {
            builder.assert_zero(st_row.clone() * (pa[j].clone() - pa_prod[j].clone()));
        }
        let mut sum_add_c: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);
        let mut sum_add_n: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);
        for sl in 0..4usize {
            let rv = v(C_OPEN_RVAL + sl);
            let rv_exp = ph0.clone() * v(C_RATE + sl)
                + ph1.clone() * v(C_RATE + 4 + sl)
                + ph2.clone() * v(C_RATE + 8 + sl)
                + ph3.clone() * v(C_RATE + 12 + sl);
            builder.assert_zero(st_row.clone() * (rv.clone() - rv_exp));
            let w_sl = ef_at(&local, C_OPEN_W + sl * 5);
            let mut w_exp: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);
            for b0 in 0..5usize {
                let sel_b = per(PP_STREAM_B + b0);
                let tot = b0 + sl;
                let bw = if tot < 5 { ext5_mul_x_pow(&p_c, tot) } else { ext5_mul_x_pow(&pa, tot - 5) };
                for j in 0..5 { w_exp[j] = w_exp[j].clone() + sel_b.clone() * bw[j].clone(); }
            }
            if sl == 3 {
                let s13 = per(PP_STREAM_S13_INIT);
                for j in 0..5 { w_exp[j] = w_exp[j].clone() + s13.clone() * p_c[j].clone(); }
            }
            for j in 0..5 { builder.assert_zero(st_row.clone() * (w_sl[j].clone() - w_exp[j].clone())); }
            let tc = ext5_scale_base(&w_sl, &(per(PP_STREAM_CURR + sl) * rv.clone()));
            let tn = ext5_scale_base(&w_sl, &(per(PP_STREAM_NEXT + sl) * rv));
            for j in 0..5 {
                sum_add_c[j] = sum_add_c[j].clone() + tc[j].clone();
                sum_add_n[j] = sum_add_n[j].clone() + tn[j].clone();
            }
        }
        let add_c_st = ef_at(&local, C_OPEN_ADD_C);
        let add_n_st = ef_at(&local, C_OPEN_ADD_N);
        for j in 0..5 {
            builder.assert_zero(st_row.clone() * (add_c_st[j].clone() - sum_add_c[j].clone()));
            builder.assert_zero(st_row.clone() * (add_n_st[j].clone() - sum_add_n[j].clone()));
            builder.when_transition().assert_zero(
                st_row.clone() * (vn(C_SUM_Z_CURR + j) - (v(C_SUM_Z_CURR + j) + add_c_st[j].clone())),
            );
            builder.when_transition().assert_zero(
                st_row.clone() * (vn(C_SUM_Z_NEXT + j) - (v(C_SUM_Z_NEXT + j) + add_n_st[j].clone())),
            );
        }
        let adv = per(PP_STREAM_ADV);
        for j in 0..5 {
            let next_p = adv.clone() * pa[j].clone() + (E::<AB>::ONE - adv.clone()) * p_c[j].clone();
            builder.when_transition().assert_zero(st_row.clone() * (vn(C_PCS_POW_C + j) - next_p));
        }
        let open_ph4 = per(PP_OPEN_PH4_HOLD);
        for j in 0..5 {
            builder.when_transition().assert_zero(open_ph4.clone() * (vn(C_SUM_Z_CURR + j) - v(C_SUM_Z_CURR + j)));
            builder.when_transition().assert_zero(open_ph4.clone() * (vn(C_SUM_Z_NEXT + j) - v(C_SUM_Z_NEXT + j)));
            builder.when_transition().assert_zero(open_ph4.clone() * (vn(C_PCS_POW_C + j) - v(C_PCS_POW_C + j)));
        }

        // 5. MMCS Trees 0..2 `SUM_X_CURR` & `SUM_X_NEXT` directly from `C_RATE[0..16]`!
        let init_sx = per(PP_INIT_SUM_X);
        for j in 0..5 {
            builder.assert_zero(init_sx.clone() * v(C_SUM_X_CURR + j));
            builder.assert_zero(init_sx.clone() * v(C_SUM_X_NEXT + j));
            builder.assert_zero(init_sx.clone() * (v(C_PCS_POW_C + j) - one_ef[j].clone()));
        }
        let t1_init = per(PP_MMCS_T1_INIT);
        let t1_end = per(PP_MMCS_T1_END);
        for j in 0..5 {
            builder.assert_zero(t1_init.clone() * (v(C_SUM_X_T1_BASE + j) - v(C_SUM_X_CURR + j)));
            builder.assert_zero(t1_end.clone() * (v(C_SUM_X_T1_END + j) - v(C_SUM_X_CURR + j)));
        }
        let ml_row = per(PP_MMCS_LEAF_ROW);
        let mut p_cur_s = p_c.clone();
        let mut mmcs_add_c: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);
        for sl in 0..4usize {
            let rv = v(C_OPEN_RVAL + sl);
            let rv_exp = ph0.clone() * v(C_RATE + sl)
                + ph1.clone() * v(C_RATE + 4 + sl)
                + ph2.clone() * v(C_RATE + 8 + sl)
                + ph3.clone() * v(C_RATE + 12 + sl);
            builder.assert_zero(ml_row.clone() * (rv.clone() - rv_exp));
            let ps = ef_at(&local, C_OPEN_W + sl * 5);
            let pa_sl = ef_at(&local, C_MMCS_PA + sl * 5);
            let sel_d = per(PP_MMCS_LEAF_CURR + sl);
            for j in 0..5 {
                builder.assert_zero(ml_row.clone() * (ps[j].clone() - p_cur_s[j].clone()));
            }
            let term = ext5_scale_base(&ps, &(sel_d.clone() * rv));
            for j in 0..5 { mmcs_add_c[j] = mmcs_add_c[j].clone() + term[j].clone(); }
            let next_ps = ext5_mul(&ps, &pcs_a);
            for j in 0..5 {
                builder.assert_zero(ml_row.clone() * (pa_sl[j].clone() - next_ps[j].clone()));
            }
            p_cur_s = core::array::from_fn(|j| {
                sel_d.clone() * pa_sl[j].clone() + (E::<AB>::ONE - sel_d.clone()) * ps[j].clone()
            });
        }
        for j in 0..5 {
            builder.assert_zero(ml_row.clone() * (v(C_OPEN_ADD_C + j) - mmcs_add_c[j].clone()));
            builder.assert_zero(ml_row.clone() * (v(C_OPEN_ADD_N + j) - p_cur_s[j].clone()));
            builder.when_transition().assert_zero(
                ml_row.clone() * (vn(C_SUM_X_CURR + j) - (v(C_SUM_X_CURR + j) + v(C_OPEN_ADD_C + j))),
            );
            builder.when_transition().assert_zero(
                ml_row.clone() * (vn(C_PCS_POW_C + j) - v(C_OPEN_ADD_N + j)),
            );
        }
        let ml_ph4 = per(PP_MMCS_PH4_HOLD);
        for j in 0..5 {
            builder.when_transition().assert_zero(ml_ph4.clone() * (vn(C_SUM_X_CURR + j) - v(C_SUM_X_CURR + j)));
            builder.when_transition().assert_zero(ml_ph4.clone() * (vn(C_PCS_POW_C + j) - v(C_PCS_POW_C + j)));
            builder.when_transition().assert_zero(per(PP_SUM_X_HOLD_ONLY) * (vn(C_SUM_X_CURR + j) - v(C_SUM_X_CURR + j)));
        }
        // Jump `C_PCS_POW_C` by `C_PCS_A153` on entry to tree 2 (`163 -> 316`), matching `trace_next` offset!
        let jump_prod = ext5_mul(&ef_at(&local, C_PCS_POW_C), &ef_at(&local, C_PCS_A153));
        for j in 0..5 {
            builder.when_transition().assert_zero(t1_end.clone() * (vn(C_PCS_POW_C + j) - jump_prod[j].clone()));
            builder.when_transition().assert_zero(t1_end.clone() * (vn(C_SUM_X_CURR + j) - v(C_SUM_X_CURR + j)));
        }

        // Hold persistent registers.
        let hold_open = per(PP_HOLD_OPEN_REGS);
        for j in 0..5 {
            builder.when_transition().assert_zero(hold_open.clone() * (vn(C_ALPHA + j) - v(C_ALPHA + j)));
            builder.when_transition().assert_zero(hold_open.clone() * (vn(C_ZETA + j) - v(C_ZETA + j)));
        }
        for j in 0..W {
            builder.when_transition().assert_zero(hold_open.clone() * (vn(C_S_OPEN_PRE + j) - v(C_S_OPEN_PRE + j)));
            builder.when_transition().assert_zero(hold_open.clone() * (vn(C_S_OPEN_POST + j) - v(C_S_OPEN_POST + j)));
        }
        builder.when_transition().assert_zero(hold_open.clone() * (vn(C_BATCH_POW_OUT) - v(C_BATCH_POW_OUT)));
        builder.when_transition().assert_zero(hold_open * (vn(C_QUERY_POW_OUT) - v(C_QUERY_POW_OUT)));

        let hold_pcs_p = per(PP_HOLD_PCS_P);
        for j in 0..5 {
            builder.when_transition().assert_zero(hold_pcs_p.clone() * (vn(C_PCS_ALPHA_P + j) - v(C_PCS_ALPHA_P + j)));
            builder.when_transition().assert_zero(hold_pcs_p.clone() * (vn(C_PCS_A153 + j) - v(C_PCS_A153 + j)));
        }
        let hold_mmcs = per(PP_HOLD_MMCS_REGS);
        for j in 0..56 { builder.when_transition().assert_zero(hold_mmcs.clone() * (vn(C_ROOTS + j) - v(C_ROOTS + j))); }
        for j in 0..5 { builder.when_transition().assert_zero(hold_mmcs.clone() * (vn(C_FINAL_POLY + j) - v(C_FINAL_POLY + j))); }
        for j in 0..20 { builder.when_transition().assert_zero(hold_mmcs.clone() * (vn(C_FRI_BETAS + j) - v(C_FRI_BETAS + j))); }
        for j in 0..26 { builder.when_transition().assert_zero(hold_mmcs.clone() * (vn(C_Q_IDX + j) - v(C_Q_IDX + j))); }
        let hold_sz = per(PP_HOLD_SUM_Z);
        for j in 0..5 {
            builder.when_transition().assert_zero(hold_sz.clone() * (vn(C_SUM_Z_CURR + j) - v(C_SUM_Z_CURR + j)));
            builder.when_transition().assert_zero(hold_sz.clone() * (vn(C_SUM_Z_NEXT + j) - v(C_SUM_Z_NEXT + j)));
        }
        let hold_sx = per(PP_HOLD_SUM_X);
        for j in 0..5 {
            builder.when_transition().assert_zero(hold_sx.clone() * (vn(C_SUM_X_T1_BASE + j) - v(C_SUM_X_T1_BASE + j)));
            builder.when_transition().assert_zero(hold_sx.clone() * (vn(C_SUM_X_T1_END + j) - v(C_SUM_X_T1_END + j)));
        }

        // 6. Query Canonical 31-bit Decomposition tied to `C_Q_IDX[q]` + exact `bitrev15` Coset Points!
        let qb = per(PP_Q_BITS);
        let mut q_sum = E::<AB>::ZERO;
        let mut q_lo15 = E::<AB>::ZERO;
        let mut q_lo27 = E::<AB>::ZERO;
        for k in 0..31 {
            let b = v(C_ST + k);
            builder.assert_zero(qb.clone() * b.clone() * (E::<AB>::ONE - b.clone()));
            q_sum = q_sum + b.clone() * E::<AB>::from_u32(1u32 << k);
            if k < 15 {
                q_lo15 = q_lo15 + b.clone() * E::<AB>::from_u32(1u32 << k);
                builder.when_transition().assert_zero(qb.clone() * (vn(C_ST + k) - b.clone()));
            }
            if k < 27 { q_lo27 = q_lo27 + b; }
        }
        builder.assert_zero(qb.clone() * (v(C_CUR_DOM_IDX) - q_lo15));
        builder.assert_zero(qb.clone() * (v(C_ST + 31) - v(C_ST + 30) * v(C_ST + 29)));
        builder.assert_zero(qb.clone() * (v(C_ST + 32) - v(C_ST + 28) * v(C_ST + 27)));
        builder.assert_zero(qb.clone() * (v(C_ST + 33) - v(C_ST + 31) * v(C_ST + 32)));
        builder.assert_zero(qb.clone() * v(C_ST + 33) * q_lo27);
        builder.assert_zero(qb.clone() * (q_sum - v(C_ST + 34)));
        for q in 0..BATCH_FRI_NUM_QUERIES {
            builder.assert_zero(per(PP_Q_LOAD + q) * (v(C_ST + 34) - v(C_Q_IDX + q)));
        }

        // QO_PTS: compute `p_14..p_0`, `s_3 = p_10^512`, `s_2 = p_9^64`, `s_1 = p_6^8`, `s_0 = p_3`, `x_q = g * p_0`.
        let qp = per(PP_Q_PTS);
        let w15 = Val::two_adic_generator(15);
        for step in 0..15usize {
            let k = 14 - step; // bit index descending 14..=0
            let c_k = w15.exp_u64(1u64 << step);
            let factor = E::<AB>::ONE + v(C_ST + k) * E::<AB>::from(c_k - Val::ONE);
            let dst = v(C_ST + 15 + step);
            if step == 0 {
                builder.assert_zero(qp.clone() * (dst - factor));
            } else {
                builder.assert_zero(qp.clone() * (dst - v(C_ST + 15 + step - 1) * factor));
            }
        }
        // `p_10` is `C_ST[15 + 4]`, `p_9` is `C_ST[15 + 5]`, `p_6` is `C_ST[15 + 8]`, `p_3` is `C_ST[15 + 11]`, `p_0` is `C_ST[15 + 14]`.
        let mut s3 = v(C_ST + 19);
        for i in 0..9 {
            let nx = v(C_ST + 30 + i);
            builder.assert_zero(qp.clone() * (nx.clone() - s3.clone() * s3));
            s3 = nx;
        }
        builder.assert_zero(qp.clone() * (v(C_FRI_S + 3) - s3));
        let mut s2 = v(C_ST + 20);
        for i in 0..6 {
            let nx = v(C_ST + 39 + i);
            builder.assert_zero(qp.clone() * (nx.clone() - s2.clone() * s2));
            s2 = nx;
        }
        builder.assert_zero(qp.clone() * (v(C_FRI_S + 2) - s2));
        let mut s1 = v(C_ST + 23);
        for i in 0..3 {
            let nx = v(C_ST + 45 + i);
            builder.assert_zero(qp.clone() * (nx.clone() - s1.clone() * s1));
            s1 = nx;
        }
        builder.assert_zero(qp.clone() * (v(C_FRI_S + 1) - s1));
        builder.assert_zero(qp.clone() * (v(C_FRI_S) - v(C_ST + 26)));
        builder.assert_zero(qp * (v(C_XQ) - v(C_ST + 29) * E::<AB>::from(Val::GENERATOR)));

        // FRI_BUF direct copy from `C_RATE[0..16]`.
        for blk in 0..3usize {
            let b_sel = per(PP_FRI_BUF_BLK + blk);
            let dst_start = blk * 16;
            let len = (40 - dst_start).min(16);
            for j in 0..len {
                builder.assert_zero(b_sel.clone() * (v(C_FRI_BUF + dst_start + j) - v(C_RATE + j)));
            }
        }
        let fbh = per(PP_FRI_BUF_HOLD);
        for j in 0..40 { builder.when_transition().assert_zero(fbh.clone() * (vn(C_FRI_BUF + j) - v(C_FRI_BUF + j))); }
        let hold_ro = per(PP_HOLD_RO_REGS);
        let hold_rv = per(PP_HOLD_RO_VAL);
        for j in 0..5 { builder.when_transition().assert_zero(hold_rv.clone() * (vn(C_CUR_RO + j) - v(C_CUR_RO + j))); }
        builder.when_transition().assert_zero(hold_rv * (vn(C_CUR_DOM_IDX) - v(C_CUR_DOM_IDX)));
        builder.when_transition().assert_zero(hold_ro.clone() * (vn(C_XQ) - v(C_XQ)));
        for j in 0..4 { builder.when_transition().assert_zero(hold_ro.clone() * (vn(C_FRI_S + j) - v(C_FRI_S + j))); }

        // Reduced opening row + `SUM_X_NEXT == pcs_alpha^153 * (T1_END - T1_BASE)`.
        let ro_calc = per(PP_RO_CALC);
        let zeta_ef = ef_at(&local, C_ZETA);
        let zeta_next_ef = ext5_scale_base(&zeta_ef, &E::<AB>::from(Val::two_adic_generator(9)));
        let xq_ef = [v(C_XQ), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO];
        let inv0 = ef_at(&local, C_ST);
        let inv1 = ef_at(&local, C_ST + 5);
        let p0 = ext5_mul(&ext5_sub(&zeta_ef, &xq_ef), &inv0);
        let p1 = ext5_mul(&ext5_sub(&zeta_next_ef, &xq_ef), &inv1);
        let t1_diff = ext5_sub(&ef_at(&local, C_SUM_X_T1_END), &ef_at(&local, C_SUM_X_T1_BASE));
        let sx_next_exp = ext5_mul(&ef_at(&local, C_PCS_A153), &t1_diff);
        let sx_next_val = ef_at(&local, C_SUM_X_NEXT);
        for j in 0..5 {
            builder.assert_zero(ro_calc.clone() * (p0[j].clone() - one_ef[j].clone()));
            builder.assert_zero(ro_calc.clone() * (p1[j].clone() - one_ef[j].clone()));
            builder.assert_zero(ro_calc.clone() * (sx_next_val[j].clone() - sx_next_exp[j].clone()));
        }
        let d_curr = ext5_sub(&ef_at(&local, C_SUM_Z_CURR), &ef_at(&local, C_SUM_X_CURR));
        let d_next = ext5_sub(&ef_at(&local, C_SUM_Z_NEXT), &sx_next_val);
        let ro_exp = ext5_add(&ext5_mul(&d_curr, &inv0), &ext5_mul(&d_next, &inv1));
        for j in 0..5 { builder.assert_zero(ro_calc.clone() * (v(C_CUR_RO + j) - ro_exp[j].clone())); }

        // Binary-tree FRI folds (trees 3..6).
        let w8 = Val::two_adic_generator(3);
        let inv_two = E::<AB>::from(Val::new(1_006_632_961));
        for round in 0..4usize {
            let sel = per(PP_FRI_FOLD + round);
            let is_arity8 = round < 3;
            let arity = if is_arity8 { 8usize } else { 2usize };
            let beta = ef_at(&local, C_FRI_BETAS + round * 5);
            let s = v(C_FRI_S + round);
            let xs: Vec<E<AB>> = if is_arity8 {
                let c = |p: u64| E::<AB>::from(w8.exp_u64(p));
                vec![s.clone(), -s.clone(), s.clone() * c(2), -(s.clone() * c(2)), s.clone() * c(1), -(s.clone() * c(1)), s.clone() * c(3), -(s.clone() * c(3))]
            } else {
                vec![s.clone(), -s.clone()]
            };
            let mut sum_oh = E::<AB>::ZERO;
            let mut pos_val = E::<AB>::ZERO;
            for k in 0..arity {
                let oh = v(C_ST + k);
                builder.assert_zero(sel.clone() * oh.clone() * (E::<AB>::ONE - oh.clone()));
                sum_oh = sum_oh + oh.clone();
                pos_val = pos_val + oh.clone() * E::<AB>::from_u32(k as u32);
                for j in 0..5 {
                    builder.assert_zero(sel.clone() * oh.clone() * (v(C_FRI_BUF + k * 5 + j) - v(C_CUR_RO + j)));
                }
            }
            builder.assert_zero(sel.clone() * (sum_oh - E::<AB>::ONE));
            // Bind `C_CUR_DOM_IDX` directly to the Merkle `parent_idx` (`C_CUR_IDX_SAVED`) of trees 3..6!
            builder.assert_zero(
                sel.clone() * (v(C_CUR_DOM_IDX) - (v(C_CUR_IDX_SAVED) * E::<AB>::from_u32(arity as u32) + pos_val)),
            );
            if round < 3 {
                builder.when_transition().assert_zero(
                    sel.clone() * (vn(C_CUR_DOM_IDX) - v(C_CUR_IDX_SAVED)),
                );
            }
            if is_arity8 {
                let beta2 = ef_at(&local, C_ST + 8);
                let beta4 = ef_at(&local, C_ST + 13);
                let b2_e = ext5_mul(&beta, &beta);
                let b4_e = ext5_mul(&beta2, &beta2);
                for j in 0..5 {
                    builder.assert_zero(sel.clone() * (beta2[j].clone() - b2_e[j].clone()));
                    builder.assert_zero(sel.clone() * (beta4[j].clone() - b4_e[j].clone()));
                }
                for k in 0..4 {
                    let lo = ef_at(&local, C_FRI_BUF + (2 * k) * 5);
                    let hi = ef_at(&local, C_FRI_BUF + (2 * k + 1) * 5);
                    let mid_k = ef_at(&local, C_ST + 18 + k * 5);
                    let prod = ext5_mul(&beta, &ext5_sub(&lo, &hi));
                    let inv = v(C_ST + 38 + k);
                    builder.assert_zero(sel.clone() * (inv.clone() * (xs[2 * k].clone() + xs[2 * k].clone()) - E::<AB>::ONE));
                    let l1 = ef_at(&local, C_ST + 42 + k * 5);
                    let exp = ext5_add(&ext5_scale_base(&ext5_add(&lo, &hi), &inv_two), &ext5_scale_base(&mid_k, &inv));
                    for j in 0..5 {
                        builder.assert_zero(sel.clone() * (mid_k[j].clone() - prod[j].clone()));
                        builder.assert_zero(sel.clone() * (l1[j].clone() - exp[j].clone()));
                    }
                }
                for k in 0..2 {
                    let lo = ef_at(&local, C_ST + 42 + (2 * k) * 5);
                    let hi = ef_at(&local, C_ST + 42 + (2 * k + 1) * 5);
                    let x2 = xs[4 * k].clone() * xs[4 * k].clone();
                    let inv = v(C_ST + 62 + k);
                    builder.assert_zero(sel.clone() * (inv.clone() * (x2.clone() + x2) - E::<AB>::ONE));
                    let mid_k = ef_at(&local, C_ST + 64 + k * 5);
                    let prod = ext5_mul(&beta2, &ext5_sub(&lo, &hi));
                    let l2 = ef_at(&local, C_ST + 74 + k * 5);
                    let exp = ext5_add(&ext5_scale_base(&ext5_add(&lo, &hi), &inv_two), &ext5_scale_base(&mid_k, &inv));
                    for j in 0..5 {
                        builder.assert_zero(sel.clone() * (mid_k[j].clone() - prod[j].clone()));
                        builder.assert_zero(sel.clone() * (l2[j].clone() - exp[j].clone()));
                    }
                }
                let lo = ef_at(&local, C_ST + 74);
                let hi = ef_at(&local, C_ST + 79);
                let x2_0 = v(C_ST + 91);
                builder.assert_zero(sel.clone() * (x2_0.clone() - xs[0].clone() * xs[0].clone()));
                let x3 = v(C_ST + 84);
                builder.assert_zero(sel.clone() * (x3.clone() - x2_0.clone() * x2_0));
                let inv = v(C_ST + 85);
                builder.assert_zero(sel.clone() * (inv.clone() * (x3.clone() + x3) - E::<AB>::ONE));
                let mid_f = ef_at(&local, C_ST + 86);
                let prod = ext5_mul(&beta4, &ext5_sub(&lo, &hi));
                let exp = ext5_add(&ext5_scale_base(&ext5_add(&lo, &hi), &inv_two), &ext5_scale_base(&mid_f, &inv));
                for j in 0..5 {
                    builder.assert_zero(sel.clone() * (mid_f[j].clone() - prod[j].clone()));
                    builder.when_transition().assert_zero(sel.clone() * (vn(C_CUR_RO + j) - exp[j].clone()));
                }
            } else {
                let lo = ef_at(&local, C_FRI_BUF);
                let hi = ef_at(&local, C_FRI_BUF + 5);
                let inv = v(C_ST + 8);
                builder.assert_zero(sel.clone() * (inv.clone() * (xs[0].clone() + xs[0].clone()) - E::<AB>::ONE));
                let mid_f = ef_at(&local, C_ST + 9);
                let prod = ext5_mul(&beta, &ext5_sub(&lo, &hi));
                let exp = ext5_add(&ext5_scale_base(&ext5_add(&lo, &hi), &inv_two), &ext5_scale_base(&mid_f, &inv));
                for j in 0..5 {
                    builder.assert_zero(sel.clone() * (mid_f[j].clone() - prod[j].clone()));
                    builder.assert_zero(sel.clone() * (exp[j].clone() - v(C_FINAL_POLY + j)));
                }
            }
        }
        builder.assert_zero(per(PP_FRI_IDX_LOAD) * (v(C_CUR_IDX_SAVED) - v(C_CUR_IDX)));
        builder.when_transition().assert_zero(per(PP_FRI_IDX_HOLD) * (vn(C_CUR_IDX_SAVED) - v(C_CUR_IDX_SAVED)));

        // 7. Periodic Barycentric Pass (strictly degree <= 4 using `PP_PER_STEP`!).
        let per_row = per(PP_PER_ROW);
        let per_first = per(PP_PER_FIRST);
        let per_last = per(PP_PER_LAST);
        let per_step = per(PP_PER_STEP);
        let g_i = per(PP_PER_G);
        let z_h = ef_at(&local, C_OOD_CLAIMS + 30);
        let diff_inv = ef_at(&local, C_PER_WORK);
        let w_i = ef_at(&local, C_PER_WORK + 5);
        let g_i_ef = [g_i.clone(), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO];
        let diff_prod = ext5_mul(&ext5_sub(&zeta_ef, &g_i_ef), &diff_inv);
        for j in 0..5 { builder.assert_zero(per_row.clone() * (diff_prod[j].clone() - one_ef[j].clone())); }
        let denom_inv = Val::from_usize(512).inverse();
        let w_exp = ext5_scale_base(&ext5_mul(&z_h, &diff_inv), &(g_i * E::<AB>::from(denom_inv)));
        for j in 0..5 { builder.assert_zero(per_row.clone() * (w_i[j].clone() - w_exp[j].clone())); }
        for k in 0..5 {
            let acc_c = C_PER_ACC_PH + k * 5;
            let term = ext5_scale_base(&w_i, &per(PP_ABS_MASK + k));
            for j in 0..5 {
                builder.assert_zero(per_first.clone() * v(acc_c + j));
                builder.when_transition().assert_zero(
                    per_step.clone() * (vn(acc_c + j) - (v(acc_c + j) + term[j].clone())),
                );
                builder.assert_zero(per_last.clone() * (v(acc_c + j) + term[j].clone() - v(C_OOD_PH + k * 5 + j)));
            }
        }
        // Verify `nx_merk_lvl`, `w_active`, `ev_bind_out`, `ev_check_root` inside R_PER!
        let misc_pcols = [per(PP_ABS_MASK + 5), per(PP_PER_ACTIVE), per(PP_ABS_MASK + 6), per(PP_ABS_MASK + 7)];
        for (k, mp) in misc_pcols.into_iter().enumerate() {
            let acc_c = C_PER_ACC_MISC + k * 5;
            let term = ext5_scale_base(&w_i, &mp);
            for j in 0..5 {
                builder.assert_zero(per_first.clone() * v(acc_c + j));
                builder.when_transition().assert_zero(
                    per_step.clone() * (vn(acc_c + j) - (v(acc_c + j) + term[j].clone())),
                );
                builder.assert_zero(per_last.clone() * (v(acc_c + j) + term[j].clone() - v(C_OOD_CLAIMS + k * 5 + j)));
            }
        }
        // Hold `C_PER_COEFFS` across R_PER..R_FINAL_OOD, verify `Z_H`, `AUX_POWS`, and final OOD identity.
        let zh_sel = per(PP_ZH_ROW);
        let mut sq = zeta_ef.clone();
        for s in 0..9 {
            let next_sq = ef_at(&local, C_ST + s * 5);
            let p = ext5_mul(&sq, &sq);
            for j in 0..5 { builder.assert_zero(zh_sel.clone() * (next_sq[j].clone() - p[j].clone())); }
            sq = next_sq;
        }
        for j in 0..5 { builder.assert_zero(zh_sel.clone() * (z_h[j].clone() - (sq[j].clone() - one_ef[j].clone()))); }

        // Verify `is_first_row(zeta)` & `is_transition(zeta)` on R_SEL_CHECK.
        let sel_r = per(PP_SEL_ROW);
        let is_first = ef_at(&local, C_OOD_CLAIMS + 35);
        let is_trans = ef_at(&local, C_OOD_CLAIMS + 40);
        let z_minus_1 = ext5_sub(&zeta_ef, &one_ef);
        let first_prod = ext5_mul(&is_first, &z_minus_1);
        let g9_inv = Val::two_adic_generator(9).inverse();
        let trans_exp = ext5_sub(&zeta_ef, &[E::<AB>::from(g9_inv), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO]);
        for j in 0..5 {
            builder.assert_zero(sel_r.clone() * (first_prod[j].clone() - z_h[j].clone()));
            builder.assert_zero(sel_r.clone() * (is_trans[j].clone() - trans_exp[j].clone()));
        }

        // Verify exact `zps[0..8]` on `R_ZPS_START..+8` (using `(z_h + 1) * s512[j] - 1`).
        let zps_row = per(PP_ZPS_ROW);
        let (s512, dinv) = inner_quotient_domains_params().expect("fixed inner quotient domains");
        let z_p1 = ext5_add(&z_h, &one_ef);
        for i in 0..8usize {
            let sel_i = per(PP_ZPS_IDX + i);
            let mut acc = one_ef.clone();
            let mut step = 0usize;
            for j in 0..8usize {
                if j == i { continue; }
                let term = ext5_sub(&ext5_scale_base(&z_p1, &E::<AB>::from(s512[j] * dinv[i][j])), &[E::<AB>::from(dinv[i][j]), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO]);
                let dst = ef_at(&local, C_ST + step * 5);
                let prod = ext5_mul(&acc, &term);
                for c in 0..5 { builder.assert_zero(sel_i.clone() * (dst[c].clone() - prod[c].clone())); }
                acc = dst;
                step += 1;
            }
            for c in 0..5 { builder.assert_zero(sel_i.clone() * (v(C_OOD_ZPS + i * 5 + c) - acc[c].clone())); }
        }
        let _ = zps_row;

        // Verify `pcs_alpha^153` and `alpha` starting powers on row `R_AUX_POWS`.
        let aux_r = per(PP_AUX_POWS);
        let mut ap = ef_at(&local, C_PCS_ALPHA_P);
        for s in 0..7 {
            let nx = ef_at(&local, C_ST + s * 5);
            let p = ext5_mul(&ap, &ap);
            for j in 0..5 { builder.assert_zero(aux_r.clone() * (nx[j].clone() - p[j].clone())); }
            ap = nx;
        }
        let t1 = ef_at(&local, C_ST + 35);
        let t2 = ef_at(&local, C_ST + 40);
        let p_t1 = ext5_mul(&ef_at(&local, C_PCS_ALPHA_P), &ef_at(&local, C_ST + 10));
        let p_t2 = ext5_mul(&t1, &ef_at(&local, C_ST + 15));
        let p_153 = ext5_mul(&t2, &ef_at(&local, C_ST + 30));
        for j in 0..5 {
            builder.assert_zero(aux_r.clone() * (t1[j].clone() - p_t1[j].clone()));
            builder.assert_zero(aux_r.clone() * (t2[j].clone() - p_t2[j].clone()));
            builder.assert_zero(aux_r.clone() * (v(C_PCS_A153 + j) - p_153[j].clone()));
        }
        // Alpha powers in `C_ST[45..110]` (`a^2..a^256` at `45..85`, intermediates at `85..110`).
        let alpha_ef = ef_at(&local, C_ALPHA);
        let alpha_inv = ef_at(&local, C_OOD_ALPHA_INV);
        let ai_prod = ext5_mul(&alpha_ef, &alpha_inv);
        for j in 0..5 { builder.assert_zero(aux_r.clone() * (ai_prod[j].clone() - one_ef[j].clone())); }
        let mut al_sq = alpha_ef.clone();
        for s in 0..8 {
            let nx = ef_at(&local, C_ST + 45 + s * 5);
            let p = ext5_mul(&al_sq, &al_sq);
            for j in 0..5 { builder.assert_zero(aux_r.clone() * (nx[j].clone() - p[j].clone())); }
            al_sq = nx;
        }
        // a^2=45, a^4=50, a^8=55, a^16=60, a^32=65, a^64=70, a^128=75, a^256=80.
        let at0 = ef_at(&local, C_ST + 85); // a^4 * a = a^5
        let at1 = ef_at(&local, C_ST + 90); // a^64 * a^2 = a^66
        let at2 = ef_at(&local, C_ST + 95); // a^64 * a^32 = a^96
        let at3 = ef_at(&local, C_ST + 100); // a^16 * a^8 = a^24
        let at4 = ef_at(&local, C_ST + 105); // a^96 * a^24 = a^120
        let chk_mul = |b: &mut AB, lhs: [E<AB>; 5], rhs: [E<AB>; 5], dst: [E<AB>; 5]| {
            let p = ext5_mul(&lhs, &rhs);
            for j in 0..5 { b.assert_zero(aux_r.clone() * (dst[j].clone() - p[j].clone())); }
        };
        chk_mul(builder, ef_at(&local, C_ST + 50), alpha_ef, at0.clone());
        chk_mul(builder, at0, ef_at(&local, C_ST + 60), ef_at(&local, C_OOD_ALPHA_21));
        chk_mul(builder, ef_at(&local, C_ST + 80), ef_at(&local, C_ST + 45), ef_at(&local, C_OOD_ALPHA_258));
        chk_mul(builder, ef_at(&local, C_ST + 70), ef_at(&local, C_ST + 45), at1.clone());
        chk_mul(builder, ef_at(&local, C_OOD_ALPHA_258), at1, ef_at(&local, C_OOD_ALPHA_324));
        chk_mul(builder, ef_at(&local, C_ST + 70), ef_at(&local, C_ST + 65), at2.clone());
        chk_mul(builder, ef_at(&local, C_ST + 60), ef_at(&local, C_ST + 55), at3.clone());
        chk_mul(builder, at2, at3, at4.clone());
        chk_mul(builder, ef_at(&local, C_OOD_ALPHA_324), at4, ef_at(&local, C_OOD_ALPHA_444));
        for j in 0..5 {
            builder.assert_zero(aux_r.clone() * (v(C_OOD_ALPHA_2 + j) - v(C_ST + 45 + j)));
        }

        // Hold OOD claims, zps, and alpha powers across R_OOD..=R_AUX_POWS2.
        let hold_ood = per(PP_OOD_HOLD_OUT);
        for j in 0..25 { builder.when_transition().assert_zero(hold_ood.clone() * (vn(C_OOD_PH + j) - v(C_OOD_PH + j))); }
        for j in 0..45 { builder.when_transition().assert_zero(hold_ood.clone() * (vn(C_OOD_CLAIMS + j) - v(C_OOD_CLAIMS + j))); }
        for j in 0..40 { builder.when_transition().assert_zero(hold_ood.clone() * (vn(C_OOD_ZPS + j) - v(C_OOD_ZPS + j))); }
        for base in [
            C_OOD_ALPHA_INV, C_OOD_A_INV2, C_OOD_A_INV15, C_OOD_ALPHA_21, C_OOD_ALPHA_2,
            C_OOD_ALPHA_258, C_OOD_ALPHA_282, C_OOD_ALPHA_324, C_OOD_ALPHA_348, C_OOD_ALPHA_395,
            C_OOD_ALPHA_396, C_OOD_ALPHA_443, C_OOD_ALPHA_444,
        ] {
            for j in 0..5 { builder.when_transition().assert_zero(hold_ood.clone() * (vn(base + j) - v(base + j))); }
        }
        for j in 0..40 { builder.when_transition().assert_zero(hold_ood.clone() * (vn(C_OOD_S8_APOW + j) - v(C_OOD_S8_APOW + j))); }

        // Full 448-constraint OOD_REPLAY + P38 + R_PER COEFF/stmt8 + R_AUX_POWS2 + R_FINAL_OOD!
        fold_tree_ood::eval_ood_and_p38(builder, &local, &next, &pv, self.network);

        let _ = (PP_OOD_BIND_ROW, PP_ZPS_ROW);
    }
}

// =============================================================================
// 5. Honest Witness Builder & P3A4 Prover / Verifier Entry Points
// =============================================================================

fn fill_single_leaf_slot_trace(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<(Vec<Val>, [Val; 8]), LedgerError> {
    if !private_transfers_activated(network) { return Err(LedgerError::InvalidStarkProof); }
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES { return Err(LedgerError::ProofTooLarge); }
    let stmt_root = statement_digest(network, statement)?;
    let pi_inner = build_inner_public_inputs(network, statement)?;
    let mmcs = verify_all_p3i3_mmcs_openings(network, statement, inner_proof_bytes)?;
    let sp = crate::recursive_sponge_air::record_inner_proof_sponge_transcript(network, statement, inner_proof_bytes)?;
    if sp.steps.len() != SPONGE_NUM_STEPS { return Err(LedgerError::InvalidStarkProof); }
    let _proof = decode_inner_proof(inner_proof_bytes)?;
    let ood_claim = crate::recursive_ood_air::extract_inner_ood_claim(network, statement, inner_proof_bytes)?;
    let fri_ext = crate::recursive_fri_air::extract_real_inner_fri_fold_chains(network, statement, inner_proof_bytes)?;

    let w = INNER_VERIFIER_WIDTH;
    let h = EXPECTED_INNER_VERIFIER_TRACE_HEIGHT;
    let mut values = vec![Val::ZERO; h * w];
    let set_perm = |values: &mut Vec<Val>, r: usize, prev: &[Val; W], rate: &[Val; 16], perm_rows: &[[Val; P_COLS]; 5]| {
        for ph in 0..5 {
            let off = (r + ph) * w;
            values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            values[off + C_RATE..off + C_RATE + 16].copy_from_slice(rate);
        }
        values[r * w + C_S_PREV..r * w + C_S_PREV + W].copy_from_slice(prev);
    };

    // 1. STMT_DIGEST (2 perms).
    let mut stmt_pre = [Val::ZERO; 25];
    stmt_pre[0] = Val::new(PROTO_V4_0);
    stmt_pre[1] = Val::new(PROTO_V4_1);
    stmt_pre[2] = Val::new(STMT_LEAF_TAG);
    for (i, &x) in pi_inner.iter().enumerate() { stmt_pre[3 + i] = Val::new(x); }
    let mut cur_st = [Val::ZERO; W];
    for blk in 0..2usize {
        let start = blk * 16;
        let take = (stmt_pre.len() - start).min(16);
        let mut rate = [Val::ZERO; 16];
        rate[..take].copy_from_slice(&stmt_pre[start..start + take]);
        let mut inp = cur_st;
        inp[..take].copy_from_slice(&rate[..take]);
        let (rows, out) = generate_perm_rows(&inp);
        set_perm(&mut values, R_STMT + blk * 5, &cur_st, &rate, &rows);
        cur_st = out;
    }
    if cur_st[..8] != stmt_root[..] { return Err(LedgerError::InvalidStarkProof); }

    // 2. SPONGE_1/2/3 (148 perms).
    let mut sp_states = Vec::with_capacity(SPONGE_NUM_STEPS);
    let mut sp_outs = Vec::with_capacity(SPONGE_NUM_STEPS);
    let mut s_cur = [Val::ZERO; W];
    for (idx, step) in sp.steps.iter().enumerate() {
        let prev = s_cur;
        let mut inp = prev;
        let k = usize::from(step.num_absorbed);
        if k > 0 {
            inp[..16].copy_from_slice(&step.absorb_rate);
            inp[16] += Val::from_u8(step.num_absorbed);
        }
        let (rows, out) = generate_perm_rows(&inp);
        sp_states.push((prev, step.absorb_rate, rows, out));
        sp_outs.push(out);
        s_cur = out;
        let dst_r = if idx < 13 { R_SPONGE_1 + idx * 5 } else if idx < 138 { R_SPONGE_2 + (idx - 13) * 5 } else { R_SPONGE_3 + (idx - 138) * 5 };
        set_perm(&mut values, dst_r, &prev, &step.absorb_rate, &rows);
    }
    let s_open_pre = sp_outs[12];
    let s_open_post = sp_outs[137];
    let alpha_b = challenge_to_basis(&sp.alpha);
    let zeta_b = challenge_to_basis(&sp.zeta);
    let pcs_alpha = fri_ext.pcs_alpha;
    let pcs_alpha_b = challenge_to_basis(&pcs_alpha);
    let pcs_a153 = pcs_alpha.exp_u64(153);
    let pcs_a153_b = challenge_to_basis(&pcs_a153);
    let final_poly_b = challenge_to_basis(&fri_ext.final_poly[0]);
    let batch_pow_word = sp_outs[137][15];
    let query_pow_word = sp_outs[146][15];
    let mut q_words = [Val::ZERO; BATCH_FRI_NUM_QUERIES];
    for j in 0..15 { q_words[j] = sp_outs[146][14 - j]; }
    for j in 0..11 { q_words[15 + j] = sp_outs[147][15 - j]; }
    for j in 0..BATCH_FRI_NUM_QUERIES {
        if (q_words[j].as_canonical_u32() as usize & ((1 << EXPECTED_INNER_MERKLE_DEPTH) - 1)) != mmcs.query_indices[j] {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    // 3. OPEN_BIND (125 perms + exact X-shift EF5 stream producing SUM_Z_CURR / SUM_Z_NEXT).
    let mut sum_z_c = Challenge::ZERO;
    let mut sum_z_n = Challenge::ZERO;
    let mut p_c = Challenge::ONE;
    let mut b_cur = 0usize;
    for i in 0..125usize {
        let s = 13 + i;
        let (ref prev, ref rate, ref rows, _) = sp_states[s];
        let r = R_OPEN_BIND + i * 5;
        set_perm(&mut values, r, prev, rate, rows);
        for ph in 0..4usize {
            let rr = r + ph;
            let off = rr * w;
            let pa = p_c * pcs_alpha;
            values[off + C_SUM_Z_CURR..off + C_SUM_Z_CURR + 5].copy_from_slice(&challenge_to_basis(&sum_z_c));
            values[off + C_SUM_Z_NEXT..off + C_SUM_Z_NEXT + 5].copy_from_slice(&challenge_to_basis(&sum_z_n));
            values[off + C_PCS_POW_C..off + C_PCS_POW_C + 5].copy_from_slice(&challenge_to_basis(&p_c));
            values[off + C_OPEN_PA..off + C_OPEN_PA + 5].copy_from_slice(&challenge_to_basis(&pa));
            let mut add_c = Challenge::ZERO;
            let mut add_n = Challenge::ZERO;
            let mut active_cnt = 0usize;
            for sl in 0..4usize {
                let lane = ph * 4 + sl;
                let rv = rate[lane];
                values[off + C_OPEN_RVAL + sl] = rv;
                let w_sl = if s == 13 && ph == 2 {
                    if sl == 3 { p_c } else { Challenge::ZERO }
                } else {
                    let tot = b_cur + sl;
                    basis_to_challenge(if tot < 5 {
                        ext5_mul_x_pow(&challenge_to_basis(&p_c), tot)
                    } else {
                        ext5_mul_x_pow(&challenge_to_basis(&pa), tot - 5)
                    })
                };
                values[off + C_OPEN_W + sl * 5..off + C_OPEN_W + (sl + 1) * 5].copy_from_slice(&challenge_to_basis(&w_sl));
                let global_v = if s == 13 {
                    if lane >= 11 { Some(lane - 11) } else { None }
                } else if s <= 136 {
                    Some(5 + (s - 14) * 16 + lane)
                } else if lane < 7 {
                    Some(1973 + lane)
                } else {
                    None
                };
                if let Some(gv) = global_v {
                    active_cnt += 1;
                    let (is_c, is_n) = opening_val_bucket(gv);
                    if is_c { add_c += w_sl * rv; }
                    if is_n { add_n += w_sl * rv; }
                }
            }
            values[off + C_OPEN_ADD_C..off + C_OPEN_ADD_C + 5].copy_from_slice(&challenge_to_basis(&add_c));
            values[off + C_OPEN_ADD_N..off + C_OPEN_ADD_N + 5].copy_from_slice(&challenge_to_basis(&add_n));
            sum_z_c += add_c;
            sum_z_n += add_n;
            if s == 13 && ph == 2 {
                b_cur = 1;
            } else {
                if b_cur + active_cnt >= 5 { p_c = pa; }
                b_cur = (b_cur + active_cnt) % 5;
            }
        }
        let off4 = (r + 4) * w;
        values[off4 + C_SUM_Z_CURR..off4 + C_SUM_Z_CURR + 5].copy_from_slice(&challenge_to_basis(&sum_z_c));
        values[off4 + C_SUM_Z_NEXT..off4 + C_SUM_Z_NEXT + 5].copy_from_slice(&challenge_to_basis(&sum_z_n));
        values[off4 + C_PCS_POW_C..off4 + C_PCS_POW_C + 5].copy_from_slice(&challenge_to_basis(&p_c));
    }

    // 4. Persistent registers.
    for r in R_SPONGE_1..=R_AUX_POWS2 {
        let off = r * w;
        values[off + C_ALPHA..off + C_ALPHA + 5].copy_from_slice(&alpha_b);
        values[off + C_ZETA..off + C_ZETA + 5].copy_from_slice(&zeta_b);
        values[off + C_BATCH_POW_OUT] = batch_pow_word;
        values[off + C_QUERY_POW_OUT] = query_pow_word;
        values[off + C_S_OPEN_PRE..off + C_S_OPEN_PRE + W].copy_from_slice(&s_open_pre);
        values[off + C_S_OPEN_POST..off + C_S_OPEN_POST + W].copy_from_slice(&s_open_post);
        values[off + C_PCS_ALPHA_P..off + C_PCS_ALPHA_P + 5].copy_from_slice(&pcs_alpha_b);
        values[off + C_PCS_A153..off + C_PCS_A153 + 5].copy_from_slice(&pcs_a153_b);
    }
    let szc_b = challenge_to_basis(&sum_z_c);
    let szn_b = challenge_to_basis(&sum_z_n);
    for r in R_OPEN_BIND + 625..R_OOD {
        let off = r * w;
        values[off + C_SUM_Z_CURR..off + C_SUM_Z_CURR + 5].copy_from_slice(&szc_b);
        values[off + C_SUM_Z_NEXT..off + C_SUM_Z_NEXT + 5].copy_from_slice(&szn_b);
    }
    for r in R_SPONGE_1..R_OOD {
        let off = r * w;
        for t in 0..MMCS_NUM_TREES {
            values[off + C_ROOTS + t * 8..off + C_ROOTS + (t + 1) * 8].copy_from_slice(&mmcs.roots[t]);
        }
        for rnd in 0..4 {
            let bb = challenge_to_basis(&fri_ext.fri_betas[rnd]);
            values[off + C_FRI_BETAS + rnd * 5..off + C_FRI_BETAS + (rnd + 1) * 5].copy_from_slice(&bb);
        }
        values[off + C_FINAL_POLY..off + C_FINAL_POLY + 5].copy_from_slice(&final_poly_b);
        values[off + C_Q_IDX..off + C_Q_IDX + BATCH_FRI_NUM_QUERIES].copy_from_slice(&q_words);
    }

    // 5. MMCS_AND_FRI (26 queries × 532 rows).
    let tree_offsets = [QO_T0, QO_T1, QO_T2, QO_T3, QO_T4, QO_T5, QO_T6];
    let mmcs_trace = crate::verifier_mmcs::build_mmcs_verification_trace(&mmcs)?;
    let mut step_by_tq: BTreeMap<(usize, usize), Vec<usize>> = BTreeMap::new();
    for (si, st) in mmcs_trace.steps.iter().enumerate() {
        step_by_tq.entry((usize::from(st.tree_idx), usize::from(st.query_idx))).or_default().push(si);
    }
    let w15 = Val::two_adic_generator(15);
    let w8 = Val::two_adic_generator(3);
    let g9 = Val::two_adic_generator(9);
    let zeta_next = sp.zeta * g9;
    let inv_two = Val::new(1_006_632_961);

    for q in 0..BATCH_FRI_NUM_QUERIES {
        let base = R_MMCS + q * MMCS_ROWS_PER_QUERY;
        let q_idx = mmcs.query_indices[q];
        let raw_q = q_words[q].as_canonical_u32();
        let bits_off = (base + QO_BITS) * w;
        let pts_off = (base + QO_PTS) * w;
        for k in 0..31 { values[bits_off + C_ST + k] = Val::new((raw_q >> k) & 1); }
        for k in 0..15 { values[pts_off + C_ST + k] = Val::new((raw_q >> k) & 1); }
        let (b30, b29, b28, b27) = ((raw_q >> 30) & 1, (raw_q >> 29) & 1, (raw_q >> 28) & 1, (raw_q >> 27) & 1);
        values[bits_off + C_ST + 31] = Val::new(b30 * b29);
        values[bits_off + C_ST + 32] = Val::new(b28 * b27);
        values[bits_off + C_ST + 33] = Val::new(b30 * b29 * b28 * b27);
        values[bits_off + C_ST + 34] = q_words[q];
        values[bits_off + C_CUR_DOM_IDX] = Val::new(q_idx as u32);

        let mut p_acc = Val::ONE;
        let mut p_arr = [Val::ONE; 15];
        for step in 0..15usize {
            let k = 14 - step;
            let c_k = w15.exp_u64(1u64 << step);
            if ((q_idx >> k) & 1) == 1 { p_acc *= c_k; }
            p_arr[step] = p_acc;
            values[pts_off + C_ST + 15 + step] = p_acc;
        }
        let mut sq3 = p_arr[4];
        for i in 0..9 { sq3 = sq3 * sq3; values[pts_off + C_ST + 30 + i] = sq3; }
        let mut sq2 = p_arr[5];
        for i in 0..6 { sq2 = sq2 * sq2; values[pts_off + C_ST + 39 + i] = sq2; }
        let mut sq1 = p_arr[8];
        for i in 0..3 { sq1 = sq1 * sq1; values[pts_off + C_ST + 45 + i] = sq1; }
        let x_q = Val::GENERATOR * p_arr[14];
        let s_pts = [p_arr[11], sq1, sq2, sq3];
        for r in base + QO_PTS..base + MMCS_ROWS_PER_QUERY {
            let off = r * w;
            values[off + C_XQ] = x_q;
            values[off + C_FRI_S..off + C_FRI_S + 4].copy_from_slice(&s_pts);
        }
        for r in base + QO_PTS..base + QO_RO {
            values[r * w + C_CUR_DOM_IDX] = Val::new(q_idx as u32);
        }

        let mut sum_x_c = Challenge::ZERO;
        let mut sum_x_t1_base = Challenge::ZERO;
        let mut sum_x_t1_end = Challenge::ZERO;
        let mut px_c = Challenge::ONE;
        let mut dom_idx = q_idx;
        let mut cur_ro = fri_ext.fold_openings[q].initial;

        for tree_idx in 0..MMCS_NUM_TREES {
            let t_base = base + tree_offsets[tree_idx];
            let leaf_perms = MMCS_LEAF_HASH_PERMS_PER_OPENING[tree_idx];
            let depth = MMCS_TREE_DEPTHS[tree_idx];
            let pre_len = MMCS_LEAF_PREIMAGE_LENS[tree_idx];
            let idxs = step_by_tq.get(&(tree_idx, q)).ok_or(LedgerError::InvalidStarkProof)?;
            let op = mmcs.opening(tree_idx, q).ok_or(LedgerError::InvalidStarkProof)?;
            if tree_idx == 1 { sum_x_t1_base = sum_x_c; }
            if tree_idx >= 3 {
                let len = op.leaf_preimage.len().min(40);
                let ro_b = challenge_to_basis(&cur_ro);
                let arity = 1usize << EXPECTED_INNER_FRI_LOG_ARITIES[tree_idx - 3];
                let parent_idx = Val::new((dom_idx / arity) as u32);
                for r in t_base..t_base + (leaf_perms + depth) * 5 + 1 {
                    let off = r * w;
                    values[off + C_FRI_BUF..off + C_FRI_BUF + len].copy_from_slice(&op.leaf_preimage[..len]);
                    values[off + C_CUR_RO..off + C_CUR_RO + 5].copy_from_slice(&ro_b);
                    values[off + C_CUR_DOM_IDX] = Val::new(dom_idx as u32);
                    if r >= t_base + leaf_perms * 5 {
                        values[off + C_CUR_IDX_SAVED] = parent_idx;
                    }
                }
            }
            for (pos, &si) in idxs.iter().enumerate() {
                let st = &mmcs_trace.steps[si];
                let r = t_base + pos * 5;
                match st.kind {
                    MmcsStepKind::LeafHash => {
                        set_perm(&mut values, r, &st.prev_state, &st.rate_input, &st.perm_rows);
                        if tree_idx < 3 {
                            let start = pos * 16;
                            for ph in 0..4usize {
                                let rr = r + ph;
                                let off = rr * w;
                                values[off + C_SUM_X_CURR..off + C_SUM_X_CURR + 5].copy_from_slice(&challenge_to_basis(&sum_x_c));
                                values[off + C_PCS_POW_C..off + C_PCS_POW_C + 5].copy_from_slice(&challenge_to_basis(&px_c));
                                let mut add_xc = Challenge::ZERO;
                                let mut p_run = px_c;
                                for sl in 0..4usize {
                                    let lane = ph * 4 + sl;
                                    let idx = start + lane;
                                    values[off + C_OPEN_RVAL + sl] = st.rate_input[lane];
                                    values[off + C_OPEN_W + sl * 5..off + C_OPEN_W + (sl + 1) * 5].copy_from_slice(&challenge_to_basis(&p_run));
                                    let pa_sl = p_run * pcs_alpha;
                                    values[off + C_MMCS_PA + sl * 5..off + C_MMCS_PA + (sl + 1) * 5].copy_from_slice(&challenge_to_basis(&pa_sl));
                                    let is_data = idx < pre_len && match tree_idx {
                                        0 => idx < 10,
                                        1 => idx < 153,
                                        2 => (idx % 14) < 10,
                                        _ => false,
                                    };
                                    if is_data {
                                        add_xc += p_run * st.rate_input[lane];
                                        p_run = pa_sl;
                                    }
                                }
                                values[off + C_OPEN_ADD_C..off + C_OPEN_ADD_C + 5].copy_from_slice(&challenge_to_basis(&add_xc));
                                values[off + C_OPEN_ADD_N..off + C_OPEN_ADD_N + 5].copy_from_slice(&challenge_to_basis(&p_run));
                                sum_x_c += add_xc;
                                px_c = p_run;
                            }
                            let off4 = (r + 4) * w;
                            values[off4 + C_SUM_X_CURR..off4 + C_SUM_X_CURR + 5].copy_from_slice(&challenge_to_basis(&sum_x_c));
                            values[off4 + C_PCS_POW_C..off4 + C_PCS_POW_C + 5].copy_from_slice(&challenge_to_basis(&px_c));
                        }
                    }
                    MmcsStepKind::MerkleCompress => {
                        let mut pair_rate = [Val::ZERO; 16];
                        pair_rate[0..8].copy_from_slice(&st.cur_digest);
                        pair_rate[8..16].copy_from_slice(&st.sib_digest);
                        set_perm(&mut values, r, &[Val::ZERO; W], &pair_rate, &st.perm_rows);
                        let lvl = usize::from(st.step_idx);
                        let shifted = st.leaf_index >> lvl;
                        values[r * w + C_CUR_IDX] = Val::new(shifted);
                        values[r * w + C_IS_RIGHT] = Val::new(u32::from(st.is_right));
                        values[(r + 4) * w + C_CUR_IDX] = Val::new(shifted);
                        values[(r + 4) * w + C_IS_RIGHT] = Val::new(u32::from(st.is_right));
                        if lvl + 1 < depth { values[(r + 5) * w + C_CUR_IDX] = Val::new(shifted >> 1); }
                        if tree_idx < 3 {
                            for ph in 0..5 {
                                let off = (r + ph) * w;
                                values[off + C_SUM_X_CURR..off + C_SUM_X_CURR + 5].copy_from_slice(&challenge_to_basis(&sum_x_c));
                                values[off + C_PCS_POW_C..off + C_PCS_POW_C + 5].copy_from_slice(&challenge_to_basis(&px_c));
                            }
                        }
                    }
                }
            }
            if tree_idx == 1 {
                sum_x_t1_end = sum_x_c;
                px_c *= pcs_a153;
            }
            if tree_idx >= 3 {
                let round = tree_idx - 3;
                let arity = 1usize << EXPECTED_INNER_FRI_LOG_ARITIES[round];
                let f_row = t_base + (leaf_perms + depth) * 5;
                let f_off = f_row * w;
                let pos = dom_idx % arity;
                values[f_off + C_ST + pos] = Val::ONE;
                values[f_off + C_CUR_RO..f_off + C_CUR_RO + 5].copy_from_slice(&challenge_to_basis(&cur_ro));
                values[f_off + C_CUR_DOM_IDX] = Val::new(dom_idx as u32);
                let evals: Vec<Challenge> = (0..arity)
                    .map(|k| basis_to_challenge(core::array::from_fn(|j| op.leaf_preimage[k * 5 + j])))
                    .collect();
                let beta = fri_ext.fri_betas[round];
                let s = s_pts[round];
                let xs: Vec<Val> = if arity == 8 {
                    vec![s, -s, s * w8.exp_u64(2), -(s * w8.exp_u64(2)), s * w8, -(s * w8), s * w8.exp_u64(3), -(s * w8.exp_u64(3))]
                } else { vec![s, -s] };
                if arity == 8 {
                    let beta2 = beta * beta;
                    let beta4 = beta2 * beta2;
                    values[f_off + C_ST + 8..f_off + C_ST + 13].copy_from_slice(&challenge_to_basis(&beta2));
                    values[f_off + C_ST + 13..f_off + C_ST + 18].copy_from_slice(&challenge_to_basis(&beta4));
                    let mut l1 = [Challenge::ZERO; 4];
                    for k in 0..4 {
                        let mid_k = beta * (evals[2 * k] - evals[2 * k + 1]);
                        let inv = (xs[2 * k] + xs[2 * k]).inverse();
                        l1[k] = (evals[2 * k] + evals[2 * k + 1]) * inv_two + mid_k * inv;
                        values[f_off + C_ST + 18 + k * 5..f_off + C_ST + 23 + k * 5].copy_from_slice(&challenge_to_basis(&mid_k));
                        values[f_off + C_ST + 38 + k] = inv;
                        values[f_off + C_ST + 42 + k * 5..f_off + C_ST + 47 + k * 5].copy_from_slice(&challenge_to_basis(&l1[k]));
                    }
                    let mut l2 = [Challenge::ZERO; 2];
                    for k in 0..2 {
                        let x2 = xs[4 * k] * xs[4 * k];
                        let inv = (x2 + x2).inverse();
                        let mid_k = beta2 * (l1[2 * k] - l1[2 * k + 1]);
                        l2[k] = (l1[2 * k] + l1[2 * k + 1]) * inv_two + mid_k * inv;
                        values[f_off + C_ST + 62 + k] = inv;
                        values[f_off + C_ST + 64 + k * 5..f_off + C_ST + 69 + k * 5].copy_from_slice(&challenge_to_basis(&mid_k));
                        values[f_off + C_ST + 74 + k * 5..f_off + C_ST + 79 + k * 5].copy_from_slice(&challenge_to_basis(&l2[k]));
                    }
                    let x2_0 = xs[0] * xs[0];
                    let x3 = x2_0 * x2_0;
                    let inv = (x3 + x3).inverse();
                    let mid_f = beta4 * (l2[0] - l2[1]);
                    cur_ro = (l2[0] + l2[1]) * inv_two + mid_f * inv;
                    values[f_off + C_ST + 84] = x3;
                    values[f_off + C_ST + 91] = x2_0;
                    values[f_off + C_ST + 85] = inv;
                    values[f_off + C_ST + 86..f_off + C_ST + 91].copy_from_slice(&challenge_to_basis(&mid_f));
                } else {
                    let inv = (xs[0] + xs[0]).inverse();
                    let mid_f = beta * (evals[0] - evals[1]);
                    cur_ro = fold_binary_native(&evals[0], &evals[1], &beta, xs[0]);
                    values[f_off + C_ST + 8] = inv;
                    values[f_off + C_ST + 9..f_off + C_ST + 14].copy_from_slice(&challenge_to_basis(&mid_f));
                }
                dom_idx /= arity;
            }
        }
        let sum_x_n = pcs_a153 * (sum_x_t1_end - sum_x_t1_base);
        let inv0 = (sp.zeta - x_q).inverse();
        let inv1 = (zeta_next - x_q).inverse();
        let ro_off = (base + QO_RO) * w;
        values[ro_off + C_ST..ro_off + C_ST + 5].copy_from_slice(&challenge_to_basis(&inv0));
        values[ro_off + C_ST + 5..ro_off + C_ST + 10].copy_from_slice(&challenge_to_basis(&inv1));
        values[ro_off + C_SUM_X_CURR..ro_off + C_SUM_X_CURR + 5].copy_from_slice(&challenge_to_basis(&sum_x_c));
        values[ro_off + C_SUM_X_NEXT..ro_off + C_SUM_X_NEXT + 5].copy_from_slice(&challenge_to_basis(&sum_x_n));
        values[ro_off + C_SUM_X_T1_BASE..ro_off + C_SUM_X_T1_BASE + 5].copy_from_slice(&challenge_to_basis(&sum_x_t1_base));
        values[ro_off + C_SUM_X_T1_END..ro_off + C_SUM_X_T1_END + 5].copy_from_slice(&challenge_to_basis(&sum_x_t1_end));
        let ro_recomputed = (sum_z_c - sum_x_c) * inv0 + (sum_z_n - sum_x_n) * inv1;
        if ro_recomputed != fri_ext.fold_openings[q].initial {
            return Err(LedgerError::InvalidStarkProof);
        }
        values[ro_off + C_CUR_RO..ro_off + C_CUR_RO + 5].copy_from_slice(&challenge_to_basis(&ro_recomputed));
        values[ro_off + C_CUR_DOM_IDX] = Val::new(q_idx as u32);
        for r in base + QO_T0..base + QO_RO {
            let off = r * w;
            values[off + C_SUM_X_T1_BASE..off + C_SUM_X_T1_BASE + 5].copy_from_slice(&challenge_to_basis(&sum_x_t1_base));
            values[off + C_SUM_X_T1_END..off + C_SUM_X_T1_END + 5].copy_from_slice(&challenge_to_basis(&sum_x_t1_end));
        }
    }

    // 6. OOD_REPLAY (125 perms).
    for i in 0..125usize {
        let (ref prev, ref rate, ref rows, _) = sp_states[13 + i];
        set_perm(&mut values, R_OOD + i * 5, prev, rate, rows);
    }

    // 7. PERIODIC_AT_ZETA (512 rows), PoW, Z_H, selectors, R_AUX_POWS, final OOD.
    let config = inner_verifier_config();
    type InnerPcsT = <InnerConfig as StarkGenericConfig>::Pcs;
    let init_domain = <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(config.pcs(), 512);
    let g_base = init_domain.first_point();
    let g_step = init_domain.next_point(g_base).ok_or(LedgerError::InvalidStarkProof)? * g_base.inverse();
    let z_h = sp.zeta.exp_power_of_2(9) - Challenge::ONE;
    let is_first = z_h * (sp.zeta - Challenge::ONE).inverse();
    let is_trans = sp.zeta - Challenge::from(Val::two_adic_generator(9).inverse());
    let denom_inv = Val::from_usize(512).inverse();
    let batch_pcols = build_batch_periodic_columns(network, std::slice::from_ref(statement))?;
    let mut ph_acc = [Challenge::ZERO; 5];
    let mut misc_acc = [Challenge::ZERO; 4];
    let mut cur_g = g_base;
    for i in 0..512usize {
        let off = (R_PER + i) * w;
        let diff_inv = (sp.zeta - Challenge::from(cur_g)).inverse();
        let w_i = z_h * diff_inv * Challenge::from(cur_g * denom_inv);
        values[off + C_OOD_CLAIMS + 30..off + C_OOD_CLAIMS + 35].copy_from_slice(&challenge_to_basis(&z_h));
        values[off + C_PER_WORK..off + C_PER_WORK + 5].copy_from_slice(&challenge_to_basis(&diff_inv));
        values[off + C_PER_WORK + 5..off + C_PER_WORK + 10].copy_from_slice(&challenge_to_basis(&w_i));
        for k in 0..5 {
            values[off + C_PER_ACC_PH + k * 5..off + C_PER_ACC_PH + (k + 1) * 5].copy_from_slice(&challenge_to_basis(&ph_acc[k]));
            ph_acc[k] += w_i * Challenge::from(batch_pcols[P_PH0 + k][i]);
        }
        let mp = [batch_pcols[P_NX_MERK_LEVEL][i], if i < 276 { Val::ONE } else { Val::ZERO }, batch_pcols[P_EV_BIND_OUT][i], batch_pcols[P_EV_CHECK_ROOT][i]];
        for k in 0..4 {
            values[off + C_PER_ACC_MISC + k * 5..off + C_PER_ACC_MISC + (k + 1) * 5].copy_from_slice(&challenge_to_basis(&misc_acc[k]));
            misc_acc[k] += w_i * Challenge::from(mp[k]);
        }
        cur_g *= g_step;
    }
    let (s512, dinv) = inner_quotient_domains_params()?;
    let z_p1 = z_h + Challenge::ONE;
    let mut zps_arr = [Challenge::ZERO; 8];
    for i in 0..8usize {
        let mut acc = Challenge::ONE;
        let mut step = 0usize;
        for j in 0..8usize {
            if j == i { continue; }
            let term = z_p1 * (s512[j] * dinv[i][j]) - Challenge::from(dinv[i][j]);
            acc *= term;
            values[(R_ZPS_START + i) * w + C_ST + step * 5..(R_ZPS_START + i) * w + C_ST + (step + 1) * 5]
                .copy_from_slice(&challenge_to_basis(&acc));
            step += 1;
        }
        if acc != ood_claim.quotient_zps[i] {
            return Err(LedgerError::InvalidStarkProof);
        }
        zps_arr[i] = acc;
    }

    let alpha_inv = sp.alpha.inverse();
    let mut al_sq = sp.alpha;
    let mut al_sq_arr = [Challenge::ZERO; 8];
    for s in 0..8 {
        al_sq = al_sq.square();
        al_sq_arr[s] = al_sq;
    }
    let at0 = al_sq_arr[1] * sp.alpha; // a^5
    let alpha_21 = at0 * al_sq_arr[3]; // a^21
    let alpha_2 = al_sq_arr[0];
    let alpha_258 = al_sq_arr[7] * al_sq_arr[0];
    let at1 = al_sq_arr[5] * al_sq_arr[0]; // a^66
    let alpha_324 = alpha_258 * at1;
    let at2 = al_sq_arr[5] * al_sq_arr[4]; // a^96
    let at3 = al_sq_arr[3] * al_sq_arr[2]; // a^24
    let at4 = at2 * at3; // a^120
    let alpha_444 = alpha_324 * at4;

    for r in R_OOD..=R_AUX_POWS2 {
        let off = r * w;
        for k in 0..5 { values[off + C_OOD_PH + k * 5..off + C_OOD_PH + (k + 1) * 5].copy_from_slice(&challenge_to_basis(&ph_acc[k])); }
        for k in 0..4 { values[off + C_OOD_CLAIMS + k * 5..off + C_OOD_CLAIMS + (k + 1) * 5].copy_from_slice(&challenge_to_basis(&misc_acc[k])); }
        values[off + C_OOD_CLAIMS + 30..off + C_OOD_CLAIMS + 35].copy_from_slice(&challenge_to_basis(&z_h));
        values[off + C_OOD_CLAIMS + 35..off + C_OOD_CLAIMS + 40].copy_from_slice(&challenge_to_basis(&is_first));
        values[off + C_OOD_CLAIMS + 40..off + C_OOD_CLAIMS + 45].copy_from_slice(&challenge_to_basis(&is_trans));
        for i in 0..8 { values[off + C_OOD_ZPS + i * 5..off + C_OOD_ZPS + (i + 1) * 5].copy_from_slice(&challenge_to_basis(&zps_arr[i])); }
        values[off + C_OOD_ALPHA_INV..off + C_OOD_ALPHA_INV + 5].copy_from_slice(&challenge_to_basis(&alpha_inv));
        values[off + C_OOD_ALPHA_21..off + C_OOD_ALPHA_21 + 5].copy_from_slice(&challenge_to_basis(&alpha_21));
        values[off + C_OOD_ALPHA_2..off + C_OOD_ALPHA_2 + 5].copy_from_slice(&challenge_to_basis(&alpha_2));
        values[off + C_OOD_ALPHA_258..off + C_OOD_ALPHA_258 + 5].copy_from_slice(&challenge_to_basis(&alpha_258));
        values[off + C_OOD_ALPHA_324..off + C_OOD_ALPHA_324 + 5].copy_from_slice(&challenge_to_basis(&alpha_324));
        values[off + C_OOD_ALPHA_444..off + C_OOD_ALPHA_444 + 5].copy_from_slice(&challenge_to_basis(&alpha_444));
    }

    let fill_pow = |values: &mut Vec<Val>, r: usize, word: Val| {
        let q = word.as_canonical_u32() >> 16;
        for k in 0..15 { values[r * w + C_ST + k] = Val::new((q >> k) & 1); }
        let (b14, b13, b12, b11) = ((q >> 14) & 1, (q >> 13) & 1, (q >> 12) & 1, (q >> 11) & 1);
        values[r * w + C_ST + 15] = Val::new(b14 * b13);
        values[r * w + C_ST + 16] = Val::new(b12 * b11);
        values[r * w + C_ST + 17] = Val::new(b14 * b13 * b12 * b11);
    };
    fill_pow(&mut values, R_BATCH_POW, batch_pow_word);
    fill_pow(&mut values, R_QUERY_POW, query_pow_word);

    let mut sq = sp.zeta;
    for s in 0..9 {
        sq = sq.square();
        values[R_ZH * w + C_ST + s * 5..R_ZH * w + C_ST + (s + 1) * 5].copy_from_slice(&challenge_to_basis(&sq));
    }
    let mut ap = pcs_alpha;
    let mut ap_arr = [Challenge::ZERO; 7];
    for s in 0..7 {
        ap = ap.square();
        ap_arr[s] = ap;
        values[R_AUX_POWS * w + C_ST + s * 5..R_AUX_POWS * w + C_ST + (s + 1) * 5].copy_from_slice(&challenge_to_basis(&ap));
    }
    let t1 = pcs_alpha * ap_arr[2];
    let t2 = t1 * ap_arr[3];
    values[R_AUX_POWS * w + C_ST + 35..R_AUX_POWS * w + C_ST + 40].copy_from_slice(&challenge_to_basis(&t1));
    values[R_AUX_POWS * w + C_ST + 40..R_AUX_POWS * w + C_ST + 45].copy_from_slice(&challenge_to_basis(&t2));
    for s in 0..8 {
        values[R_AUX_POWS * w + C_ST + 45 + s * 5..R_AUX_POWS * w + C_ST + 50 + s * 5].copy_from_slice(&challenge_to_basis(&al_sq_arr[s]));
    }
    values[R_AUX_POWS * w + C_ST + 85..R_AUX_POWS * w + C_ST + 90].copy_from_slice(&challenge_to_basis(&at0));
    values[R_AUX_POWS * w + C_ST + 90..R_AUX_POWS * w + C_ST + 95].copy_from_slice(&challenge_to_basis(&at1));
    values[R_AUX_POWS * w + C_ST + 95..R_AUX_POWS * w + C_ST + 100].copy_from_slice(&challenge_to_basis(&at2));
    values[R_AUX_POWS * w + C_ST + 100..R_AUX_POWS * w + C_ST + 105].copy_from_slice(&challenge_to_basis(&at3));
    values[R_AUX_POWS * w + C_ST + 105..R_AUX_POWS * w + C_ST + 110].copy_from_slice(&challenge_to_basis(&at4));

    let q_zeta: Challenge = ood_claim.quotient_zps.iter().zip(ood_claim.quotient_chunks.iter()).map(|(&zp, &qc)| zp * qc).sum();
    let c_zeta = z_h * q_zeta;
    fold_tree_ood::fill_ood_and_p38_trace(
        &mut values,
        network,
        statement,
        &pi_inner,
        &sp_states,
        sp.alpha,
        z_h,
        is_first,
        is_trans,
        &zps_arr,
        &ph_acc,
        &misc_acc,
        &batch_pcols,
        g_base,
        g_step,
        sp.zeta,
        c_zeta,
        q_zeta,
    )?;

    let _ = delta_contrib_words_v4;
    Ok((values, stmt_root))
}

fn fill_fold_pair_rows(
    values: &mut [Val],
    r0: usize,
    left: &[Val; 8],
    right: &[Val; 8],
) -> Result<[Val; 8], LedgerError> {
    let w = INNER_VERIFIER_WIDTH;
    let set_perm = |values: &mut [Val], r: usize, prev: &[Val; W], rate: &[Val; 16], perm_rows: &[[Val; P_COLS]; 5]| {
        for ph in 0..5 {
            let off = (r + ph) * w;
            values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            values[off + C_RATE..off + C_RATE + 16].copy_from_slice(rate);
        }
        values[r * w + C_S_PREV..r * w + C_S_PREV + W].copy_from_slice(prev);
    };

    let mut rate0 = [Val::ZERO; 16];
    rate0[0..8].copy_from_slice(left);
    rate0[8..16].copy_from_slice(right);
    let mut inp0 = [Val::ZERO; W];
    inp0[..16].copy_from_slice(&rate0);
    let (rows0, out0) = generate_perm_rows(&inp0);
    set_perm(values, r0, &[Val::ZERO; W], &rate0, &rows0);

    let mut rate1 = [Val::ZERO; 16];
    rate1[0] = Val::new(PROTO_V4_0);
    rate1[1] = Val::new(PROTO_V4_1);
    rate1[2] = Val::new(STMT_NODE_TAG);
    let mut inp1 = out0;
    inp1[..8].copy_from_slice(&rate1[..8]);
    let (rows1, out1) = generate_perm_rows(&inp1);
    set_perm(values, r0 + 5, &out0, &rate1, &rows1);

    let out_digest: [Val; 8] = core::array::from_fn(|j| out1[j]);
    if out_digest != fold_statement_pair(left, right) {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(out_digest)
}

fn build_inner_verifier_trace_batch(
    network: LedgerNetwork,
    entries: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<(RowMajorMatrix<Val>, [Val; 8]), LedgerError> {
    if !private_transfers_activated(network) { return Err(LedgerError::InvalidStarkProof); }
    let num_real_leaves = entries.len();
    let num_slots = expected_p3a4_slot_count(num_real_leaves)?;
    let w = INNER_VERIFIER_WIDTH;
    let slot_h = EXPECTED_INNER_VERIFIER_TRACE_HEIGHT;
    let total_h = num_slots * slot_h;
    let mut values = vec![Val::ZERO; total_h * w];
    let mut leaf_digests = Vec::with_capacity(num_real_leaves);

    for (slot, (statement, inner_proof_bytes)) in entries.iter().enumerate() {
        let (slot_vals, digest) = fill_single_leaf_slot_trace(network, statement, inner_proof_bytes)?;
        let dst = slot * slot_h * w;
        values[dst..dst + slot_h * w].copy_from_slice(&slot_vals);
        leaf_digests.push(digest);
    }

    let root = match num_slots {
        1 => leaf_digests[0],
        2 => {
            let r_s1 = slot_h + R_FOLD_0;
            for r in R_STMT + 9..=r_s1 {
                values[r * w + C_FOLD_LEFT..r * w + C_FOLD_LEFT + 8].copy_from_slice(&leaf_digests[0]);
            }
            for r in slot_h + R_STMT + 9..=r_s1 {
                values[r * w + C_FOLD_RIGHT..r * w + C_FOLD_RIGHT + 8].copy_from_slice(&leaf_digests[1]);
            }
            fill_fold_pair_rows(&mut values, r_s1, &leaf_digests[0], &leaf_digests[1])?
        }
        4 => {
            let r_s1 = slot_h + R_FOLD_0;
            let r_s3_0 = 3 * slot_h + R_FOLD_0;
            let r_s3_1 = 3 * slot_h + R_FOLD_1;
            for r in R_STMT + 9..=r_s1 {
                values[r * w + C_FOLD_LEFT..r * w + C_FOLD_LEFT + 8].copy_from_slice(&leaf_digests[0]);
            }
            for r in slot_h + R_STMT + 9..=r_s1 {
                values[r * w + C_FOLD_RIGHT..r * w + C_FOLD_RIGHT + 8].copy_from_slice(&leaf_digests[1]);
            }
            let node_01 = fill_fold_pair_rows(&mut values, r_s1, &leaf_digests[0], &leaf_digests[1])?;
            for r in r_s1 + 9..=r_s3_1 {
                values[r * w + C_FOLD_NODE01..r * w + C_FOLD_NODE01 + 8].copy_from_slice(&node_01);
            }
            for r in 2 * slot_h + R_STMT + 9..=r_s3_0 {
                values[r * w + C_FOLD_LEFT..r * w + C_FOLD_LEFT + 8].copy_from_slice(&leaf_digests[2]);
            }
            let right_23 = if num_real_leaves == 4 {
                for r in 3 * slot_h + R_STMT + 9..=r_s3_0 {
                    values[r * w + C_FOLD_RIGHT..r * w + C_FOLD_RIGHT + 8].copy_from_slice(&leaf_digests[3]);
                }
                leaf_digests[3]
            } else {
                empty_statement_node()
            };
            let node_23 = fill_fold_pair_rows(&mut values, r_s3_0, &leaf_digests[2], &right_23)?;
            fill_fold_pair_rows(&mut values, r_s3_1, &node_01, &node_23)?
        }
        _ => return Err(LedgerError::InvalidPrivateStatement),
    };

    let statements: Vec<PrivateTransferStatement> = entries.iter().map(|(s, _)| s.clone()).collect();
    if root != compute_statements_merkle_root(network, &statements)? {
        return Err(LedgerError::InvalidStarkProof);
    }

    Ok((RowMajorMatrix::new(values, w), root))
}

#[cfg(test)]
fn build_inner_verifier_trace(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<(RowMajorMatrix<Val>, [Val; 8]), LedgerError> {
    build_inner_verifier_trace_batch(network, &[(statement.clone(), inner_proof_bytes.to_vec())])
}

/// Prove a multi-leaf (`N in 1..=4`, `K = N.next_power_of_two() in {1, 2, 4}`)
/// `P3A4` proof wrapping `N` real `P3I3` inner proofs into a single outer
/// SHA-256-FRI STARK with **no** `inner_proofs` serialized on the wire.
pub fn prove_p3a4_folded_batch(
    network: LedgerNetwork,
    entries: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) { return Err(LedgerError::InvalidStarkProof); }
    let batch_count = entries.len();
    let _ = expected_p3a4_slot_count(batch_count)?;
    let (trace, stmt_root) = build_inner_verifier_trace_batch(network, entries)?;
    let pi_u32 = build_p3a4_public_inputs(network, batch_count as u32, &stmt_root)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let statements: Vec<PrivateTransferStatement> = entries.iter().map(|(s, _)| s.clone()).collect();
    let air = InnerVerifierAir::new_batch(network, &statements)?;
    let config: Config = p3a4_prover_config();
    let outer_proof = p3_uni_stark::prove(&config, &air, trace, &pi).map_err(|_| LedgerError::InvalidStarkProof)?;
    let (domain_sep_lo, domain_sep_hi) = p3a4_domain_sep(network);
    encode_p3a4_proof(
        &P3a4Proof {
            network,
            batch_count: batch_count as u32,
            statements_merkle_root: stmt_root,
            domain_sep_lo,
            domain_sep_hi,
            outer_proof,
        },
        INNER_VERIFIER_WIDTH,
    )
}

/// Fail-closed verifier for a `P3A4` proof (`N in 1..=4`) against ONLY
/// `(network, statements, p3a4_bytes)` — zero `inner_proofs` on the wire and
/// zero calls to `p3_uni_stark::verify` on any inner proof.
pub fn verify_p3a4_folded_batch(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    p3a4_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) { return Err(LedgerError::InvalidStarkProof); }
    if p3a4_bytes.len() > MAX_P3A4_PROOF_BYTES { return Err(LedgerError::ProofTooLarge); }
    let batch_count = statements.len();
    let expected_deg = expected_p3a4_degree_bits(batch_count)?;
    for stmt in statements {
        validate_statement_shape(stmt)?;
    }
    let expected_root = compute_statements_merkle_root(network, statements)?;
    let (expected_lo, expected_hi) = p3a4_domain_sep(network);

    let decoded = decode_p3a4_proof(p3a4_bytes, INNER_VERIFIER_WIDTH)?;
    if decoded.network != network
        || decoded.batch_count as usize != batch_count
        || decoded.statements_merkle_root != expected_root
        || decoded.domain_sep_lo != expected_lo
        || decoded.domain_sep_hi != expected_hi
        || decoded.outer_proof.degree_bits != expected_deg
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let pi_u32 = build_p3a4_public_inputs(network, batch_count as u32, &expected_root)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = InnerVerifierAir::new_batch(network, statements)?;
    let config: Config = p3a4_verifier_config();

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &decoded.outer_proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(LedgerError::InvalidStarkProof),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::StarkDigest;
    use crate::poseidon2::empty_root;
    use crate::witness::{keypair_from_seed, InputNoteWitness, OutputNoteWitness, TransferWitness};
    use mastercoin_ledger_core::AccountId;
    use p3_air::RowWindow;

    fn digest_seed(tag: u32) -> StarkDigest {
        StarkDigest([
            tag.wrapping_mul(17).wrapping_add(1) % BABY_BEAR_P,
            tag.wrapping_mul(31).wrapping_add(2) % BABY_BEAR_P,
            tag.wrapping_mul(47).wrapping_add(3) % BABY_BEAR_P,
            tag.wrapping_mul(61).wrapping_add(4) % BABY_BEAR_P,
            tag.wrapping_mul(73).wrapping_add(5) % BABY_BEAR_P,
            tag.wrapping_mul(89).wrapping_add(6) % BABY_BEAR_P,
            tag.wrapping_mul(101).wrapping_add(7) % BABY_BEAR_P,
            tag.wrapping_mul(113).wrapping_add(8) % BABY_BEAR_P,
        ])
    }

    fn sample_inner_asset(
        net: LedgerNetwork,
        seed: u8,
        asset: u32,
        amount: u64,
    ) -> (PrivateTransferStatement, Vec<u8>) {
        let root = empty_root(net).to_bytes();
        let (_sk, pk) = keypair_from_seed(net, &[seed; 32]);
        let mut acct: AccountId = [0x02u8; 33];
        acct[1] = seed;
        let wit = TransferWitness {
            inputs: [
                InputNoteWitness::dummy(digest_seed(seed as u32 * 10 + 1), digest_seed(seed as u32 * 10 + 2)),
                InputNoteWitness::dummy(digest_seed(seed as u32 * 10 + 3), digest_seed(seed as u32 * 10 + 4)),
            ],
            outputs: [
                OutputNoteWitness { amount, pk_hash: pk, salt: digest_seed(seed as u32 * 10 + 5) },
                OutputNoteWitness { amount: 0, pk_hash: pk, salt: digest_seed(seed as u32 * 10 + 6) },
            ],
        };
        crate::inner_stark::prove_inner_private_transfer(
            net,
            asset,
            PrivateDeltaMode::Shield,
            amount,
            Some(acct),
            root,
            &wit,
        )
        .expect("sample inner P3I3 proof")
    }

    fn sample_inner(net: LedgerNetwork, seed: u8, amount: u64) -> (PrivateTransferStatement, Vec<u8>) {
        sample_inner_asset(net, seed, 1, amount)
    }

    struct DebugFolder<'a> {
        row: usize,
        cur: &'a [Val],
        nxt: &'a [Val],
        pre: RowWindow<'a, Val>,
        per: &'a [Val],
        pi: &'a [Val],
        is_first: Val,
        is_last: Val,
        is_trans: Val,
        idx: usize,
        failures: Vec<(usize, usize, Val)>,
    }

    impl<'a> AirBuilder for DebugFolder<'a> {
        type F = Val;
        type Expr = Val;
        type Var = Val;
        type PreprocessedWindow = RowWindow<'a, Val>;
        type MainWindow = RowWindow<'a, Val>;
        type PublicVar = Val;
        type PeriodicVar = Val;
        fn main(&self) -> Self::MainWindow {
            RowWindow::from_two_rows(self.cur, self.nxt)
        }
        fn preprocessed(&self) -> &Self::PreprocessedWindow { &self.pre }
        fn is_first_row(&self) -> Val { self.is_first }
        fn is_last_row(&self) -> Val { self.is_last }
        fn is_transition(&self) -> Val { self.is_trans }
        fn assert_zero<I: Into<Val>>(&mut self, x: I) {
            let v = x.into();
            if v != Val::ZERO && self.failures.len() < 20 {
                self.failures.push((self.row, self.idx, v));
            }
            self.idx += 1;
        }
        fn public_values(&self) -> &[Val] { self.pi }
        fn periodic_values(&self) -> &[Val] { self.per }
    }

    #[test]
    fn fold_tree_debug_constraints_and_log_q() {
        let net = LedgerNetwork::Signet;
        let (stmt, inner) = sample_inner(net, 0x61, 42_000);
        let (trace, root) = build_inner_verifier_trace(net, &stmt, &inner).expect("trace");
        let pi_u32 = build_p3a4_public_inputs(net, 1, &root).expect("pi");
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        let air = InnerVerifierAir::new(net, &stmt).expect("air");

        let cfg = p3a4_verifier_config();
        let dom = <crate::config::Pcs as Pcs<Challenge, crate::config::Challenger>>::natural_domain_for_degree(
            cfg.pcs(),
            EXPECTED_INNER_VERIFIER_TRACE_HEIGHT,
        );
        let layout = AirLayout {
            main_width: air.width(),
            num_public_values: air.num_public_values(),
            num_periodic_columns: air.num_periodic_columns(),
            ..Default::default()
        };
        let log_q = get_log_num_quotient_chunks_for_domain::<Val, _>(&air, layout.clone(), dom, cfg.is_zk());
        println!("log_q = {log_q}, width = {}, periodic = {}", air.width(), air.num_periodic_columns());
        if log_q != 2 {
            let syms = p3_air::symbolic::get_symbolic_constraints(&air, layout);
            let mut high = Vec::new();
            for (ci, s) in syms.iter().enumerate() {
                let d = s.degree_multiple();
                if d > 4 { high.push((ci, d)); }
            }
            println!("constraints with degree > 4 (count={}): {:?}", high.len(), &high[..high.len().min(20)]);
        }

        // Cross-check OOD_REPLAY registers right at row R_OOD + 490 against proof.opened_values!
        let _p = decode_inner_proof(&inner).expect("decode");
        let t_loc = &_p.opened_values.trace_local;
        let t_nxt = _p.opened_values.trace_next.as_ref().unwrap();
        let w = INNER_VERIFIER_WIDTH;
        let get = |r: usize, col: usize| -> Challenge {
            basis_to_challenge(core::array::from_fn(|j| trace.values[r * w + col + j]))
        };
        let zeta = get(R_OOD, C_ZETA);
        let rr = R_OOD + 490;
        println!("OOD reg checks at R_OOD+490:");
        println!("  loc_a == trace_local.C_A: {}", (0..8).all(|j| get(rr, C_OOD_SIDE + j * 5) == t_loc[120 + j]));
        println!("  loc_b == trace_local.C_B: {}", (0..8).all(|j| get(rr, C_OOD_SIDE + (8 + j) * 5) == t_loc[128 + j]));
        println!("  loc_c0..6 == trace_local.C_C[0..6]: {}", (0..6).all(|j| get(rr, C_OOD_SIDE + (16 + j) * 5) == t_loc[136 + j]));
        println!("  loc_acc == trace_local.C_ACC: {}", (0..4).all(|j| get(rr, C_OOD_SIDE + (22 + j) * 5) == t_loc[144 + j]));
        println!("  nxt_st == trace_next.C_ST: {}", (0..24).all(|j| get(rr, C_OOD_B + j * 5) == t_nxt[j]));
        println!("  nxt_a == trace_next.C_A: {}", (0..8).all(|j| get(rr, C_OOD_NS_HEAD + j * 5) == t_nxt[120 + j]));
        println!("  nxt_b == trace_next.C_B: {}", (0..8).all(|j| get(rr, C_OOD_NS_HEAD + (8 + j) * 5) == t_nxt[128 + j]));
        println!("  nxt_c0..2 == trace_next.C_C[0..2]: {}", (0..2).all(|j| get(rr, C_OOD_NS_TAIL + j * 5) == t_nxt[136 + j]));
        println!("  nxt_acc == trace_next.C_ACC: {}", (0..4).all(|j| get(rr, C_OOD_NS_TAIL + (2 + j) * 5) == t_nxt[144 + j]));
        let c_ref = crate::recursive_ood_air::extract_inner_ood_claim(net, &stmt, &inner).expect("ood claim");
        let b_pcols = build_batch_periodic_columns(net, std::slice::from_ref(&stmt)).unwrap();
        let cfg_in = inner_verifier_config();
        let dom_in = <<InnerConfig as StarkGenericConfig>::Pcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(cfg_in.pcs(), 512);
        let gb = dom_in.first_point();
        let gs = dom_in.next_point(gb).unwrap() * gb.inverse();
        let zh = zeta.exp_power_of_2(9) - Challenge::ONE;
        let di = Val::from_usize(512).inverse();
        let mut pz = vec![Challenge::ZERO; b_pcols.len()];
        let mut cg = gb;
        for i in 0..512 {
            let wi = zh * (zeta - Challenge::from(cg)).inverse() * Challenge::from(cg * di);
            for (p, col) in b_pcols.iter().enumerate() { pz[p] += wi * col[i]; }
            cg *= gs;
        }
        let pi_in: Vec<Val> = build_inner_public_inputs(net, &stmt).unwrap().into_iter().map(Val::new).collect();
        let is_f = zh * (zeta - Challenge::ONE).inverse();
        let is_t = zeta - Challenge::from(Val::two_adic_generator(9).inverse());
        let (ref_c, ref_cnt) = crate::verifier_ood_eval::eval_batch_transfer_ood_at_selectors(
            t_loc, t_nxt, &pz, &pi_in, is_f, is_t, c_ref.alpha,
        ).unwrap();
        assert_eq!(ref_c, zh * c_ref.quotient_zps.iter().zip(&c_ref.quotient_chunks).map(|(&a, &b)| a * b).sum::<Challenge>());
        assert_eq!(ref_cnt, 448);

        let h = trace.values.len() / w;
        let mut per_row = vec![Val::ZERO; INNER_VERIFIER_NUM_PERIODIC];
        let mut total_fails = Vec::new();
        for r in 0..h {
            let cur = &trace.values[r * w..(r + 1) * w];
            let nxt_r = (r + 1) % h;
            let nxt = &trace.values[nxt_r * w..(nxt_r + 1) * w];
            for c in 0..INNER_VERIFIER_NUM_PERIODIC {
                let col = &air.periodic[c];
                per_row[c] = col[r % col.len()];
            }
            let mut df = DebugFolder {
                row: r,
                cur,
                nxt,
                pre: RowWindow::from_two_rows(&[], &[]),
                per: &per_row,
                pi: &pi,
                is_first: if r == 0 { Val::ONE } else { Val::ZERO },
                is_last: if r + 1 == h { Val::ONE } else { Val::ZERO },
                is_trans: if r + 1 < h { Val::ONE } else { Val::ZERO },
                idx: 0,
                failures: Vec::new(),
            };
            air.eval(&mut df);
            if !df.failures.is_empty() {
                total_fails.extend(df.failures);
                if total_fails.len() >= 25 { break; }
            }
        }
        assert!(total_fails.is_empty(), "constraint failures: {:?}", total_fails);
        assert_eq!(log_q, 2, "InnerVerifierAir must stay within 8 hiding quotient chunks (log_q == 2)");
    }

    fn eval_failures(air: &InnerVerifierAir, trace: &RowMajorMatrix<Val>, pi: &[Val]) -> usize {
        let w = INNER_VERIFIER_WIDTH;
        let h = trace.values.len() / w;
        let mut per_row = vec![Val::ZERO; INNER_VERIFIER_NUM_PERIODIC];
        let mut count = 0usize;
        for r in 0..h {
            let cur = &trace.values[r * w..(r + 1) * w];
            let nxt_r = (r + 1) % h;
            let nxt = &trace.values[nxt_r * w..(nxt_r + 1) * w];
            for c in 0..INNER_VERIFIER_NUM_PERIODIC {
                let col = &air.periodic[c];
                per_row[c] = col[r % col.len()];
            }
            let mut df = DebugFolder {
                row: r,
                cur,
                nxt,
                pre: RowWindow::from_two_rows(&[], &[]),
                per: &per_row,
                pi,
                is_first: if r == 0 { Val::ONE } else { Val::ZERO },
                is_last: if r + 1 == h { Val::ONE } else { Val::ZERO },
                is_trans: if r + 1 < h { Val::ONE } else { Val::ZERO },
                idx: 0,
                failures: Vec::new(),
            };
            air.eval(&mut df);
            count += df.failures.len();
            if count > 0 { break; }
        }
        count
    }

    #[test]
    fn fold_tree_debug_rejects_witness_tampers_across_every_phase() {
        let net = LedgerNetwork::Signet;
        let (stmt, inner) = sample_inner(net, 0x62, 55_000);
        let (base_trace, root) = build_inner_verifier_trace(net, &stmt, &inner).expect("trace");
        let pi_u32 = build_p3a4_public_inputs(net, 1, &root).expect("pi");
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        let air = InnerVerifierAir::new(net, &stmt).expect("air");
        let w = INNER_VERIFIER_WIDTH;

        let tampers: &[(&str, usize, usize)] = &[
            ("STMT_DIGEST word", 0, C_RATE),
            ("SPONGE_1 alpha", R_SPONGE_1 + 30, C_ALPHA),
            ("SPONGE_2 zeta", R_SPONGE_1 + 35, C_ZETA),
            ("OPEN_BIND sum_z_curr", R_OPEN_BIND + 10, C_SUM_Z_CURR),
            ("MMCS leaf rate", R_MMCS + 2, C_RATE),
            ("MMCS root digest", R_MMCS + 80, C_ROOTS),
            ("FRI fold ro", R_MMCS + 394, C_CUR_RO),
            ("FRI dom_idx tie", R_MMCS + 393, C_CUR_IDX_SAVED),
            ("OOD_REPLAY cur_ef", R_OOD + 20, C_OOD_CUR_EF),
            ("OOD_REPLAY q_zeta", R_OOD + 500, C_OOD_Q_ZETA),
            ("OOD_REPLAY coeff_stash", R_OOD + 615, C_OOD_COEFF_STASH),
            ("R_PER acc_c", R_PER + 100, C_PER_ACC_MISC + 30),
            ("R_PER stmt8_bind", R_PER + 100, C_PER_ACC_MISC + 20),
            ("R_FINAL_OOD coeff_bo", R_FINAL_OOD, C_PER_COEFF_BO),
            ("R_BATCH_POW word", R_BATCH_POW, C_BATCH_POW_OUT),
            ("R_QUERY_POW word", R_QUERY_POW, C_QUERY_POW_OUT),
            ("R_ZH z_h", R_ZH, C_OOD_CLAIMS + 30),
            ("R_ZPS_START zps0", R_ZPS_START, C_OOD_ZPS),
        ];
        for &(label, row, col) in tampers {
            let mut m = base_trace.clone();
            m.values[row * w + col] += Val::ONE;
            assert!(
                eval_failures(&air, &m, &pi) > 0,
                "tamper '{label}' at ({row}, {col}) MUST violate at least one constraint"
            );
        }
    }

    #[test]
    fn fold_tree_statements_merkle_root_and_codec_bounds() {
        let net = LedgerNetwork::Signet;
        let (s1, _) = sample_inner(net, 0x71, 10_000);
        let (s2, _) = sample_inner(net, 0x72, 20_000);
        let (s3, _) = sample_inner(net, 0x73, 30_000);
        let (s4, _) = sample_inner(net, 0x74, 40_000);

        assert!(compute_statements_merkle_root(net, &[]).is_err());
        let r1 = compute_statements_merkle_root(net, std::slice::from_ref(&s1)).expect("r1");
        let r2 = compute_statements_merkle_root(net, &[s1.clone(), s2.clone()]).expect("r2");
        let r3 = compute_statements_merkle_root(net, &[s1.clone(), s2.clone(), s3.clone()]).expect("r3");
        let r4 = compute_statements_merkle_root(net, &[s1.clone(), s2.clone(), s3.clone(), s4.clone()]).expect("r4");
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        assert_ne!(r3, r4);
        assert_ne!(r1, compute_statements_merkle_root(LedgerNetwork::Testnet, &[s1.clone()]).unwrap());
        let mut s1_t = s1.clone();
        s1_t.delta_amount += 1;
        assert_ne!(r1, compute_statements_merkle_root(net, &[s1_t]).unwrap());
        assert_ne!(
            compute_statements_merkle_root(net, &[s1, s2.clone()]).unwrap(),
            compute_statements_merkle_root(net, &[s2, s3]).unwrap()
        );

        // Mainnet gate refusal.
        assert!(prove_p3a4_folded_batch(LedgerNetwork::Mainnet, &[]).is_err());
        assert!(verify_p3a4_folded_batch(LedgerNetwork::Mainnet, &[], b"P3A4").is_err());
        // Codec rejections.
        assert!(decode_p3a4_proof(b"", INNER_VERIFIER_WIDTH).is_err());
        assert!(decode_p3a4_proof(b"P3A3", INNER_VERIFIER_WIDTH).is_err());
        assert!(decode_p3a4_proof(&[b'P', b'3', b'A', b'4', 0, 0, 0, 0], INNER_VERIFIER_WIDTH).is_err());
        assert!(decode_p3a4_proof(&vec![0u8; MAX_P3A4_PROOF_BYTES + 1], INNER_VERIFIER_WIDTH).is_err());
    }

    static P3A4_TEST_MUTEX: Mutex<()> = Mutex::new(());

    #[test]
    fn fold_tree_p3a4_end_to_end_prove_verify_and_tampers() {
        let _guard = P3A4_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let net = LedgerNetwork::Signet;
        let (stmt, inner) = sample_inner(net, 0x81, 123_456);
        let t0 = std::time::Instant::now();
        let proof_bytes = prove_p3a4_folded_batch(net, &[(stmt.clone(), inner.clone())])
            .expect("real P3A4 K=1 prove");
        let prove_ms = t0.elapsed().as_millis();
        assert_eq!(&proof_bytes[..4], b"P3A4");
        assert!(proof_bytes.len() <= MAX_P3A4_PROOF_BYTES);
        // Mainnet must refuse even a valid Signet proof.
        assert!(verify_p3a4_folded_batch(LedgerNetwork::Mainnet, std::slice::from_ref(&stmt), &proof_bytes).is_err());

        let t1 = std::time::Instant::now();
        verify_p3a4_folded_batch(net, std::slice::from_ref(&stmt), &proof_bytes)
            .expect("real P3A4 K=1 verify");
        let verify_ms = t1.elapsed().as_millis();

        let witness_bytes = proof_bytes.len();
        let approx_vb = (witness_bytes + 3) / 4 + 120; // witness discounted 4:1 + ~120 vB base tx
        println!(
            "P3A4 N=1 (K=1, deg={}) E2E: bytes={witness_bytes} ({:.1} KiB), prove_ms={prove_ms}, verify_ms={verify_ms}, approx_taproot_vb={approx_vb}",
            expected_p3a4_degree_bits(1).unwrap(),
            witness_bytes as f64 / 1024.0
        );

        // Trailing byte rejection.
        let mut trailing = proof_bytes.clone();
        trailing.push(0x00);
        assert!(verify_p3a4_folded_batch(net, std::slice::from_ref(&stmt), &trailing).is_err());
        // Truncated rejection.
        assert!(verify_p3a4_folded_batch(net, std::slice::from_ref(&stmt), &proof_bytes[..proof_bytes.len() - 1]).is_err());
        // Wrong network rejection.
        assert!(verify_p3a4_folded_batch(LedgerNetwork::Testnet, std::slice::from_ref(&stmt), &proof_bytes).is_err());
        // Wrong statement rejection.
        let mut wrong_stmt = stmt.clone();
        wrong_stmt.delta_amount += 1;
        assert!(verify_p3a4_folded_batch(net, &[wrong_stmt], &proof_bytes).is_err());
        // Wrong proof count (0 and 2) rejection.
        assert!(verify_p3a4_folded_batch(net, &[], &proof_bytes).is_err());
        assert!(verify_p3a4_folded_batch(net, &[stmt.clone(), stmt.clone()], &proof_bytes).is_err());
        // Flipped proof bytes across header, root, and body.
        for pos in [0usize, 3, 7, 16, 40, proof_bytes.len() / 2, proof_bytes.len() - 1] {
            let mut bad = proof_bytes.clone();
            bad[pos] ^= 0x01;
            assert!(
                verify_p3a4_folded_batch(net, std::slice::from_ref(&stmt), &bad).is_err(),
                "flipped byte at {pos} MUST fail verify_p3a4_folded_batch"
            );
        }
    }

    #[test]
    fn fold_tree_debug_multi_leaf_n1_n2_n3_n4_and_fold_tampers() {
        let net = LedgerNetwork::Signet;
        let all_entries = [
            sample_inner_asset(net, 0x91, 1, 11_000),
            sample_inner_asset(net, 0x92, 2, 22_000),
            sample_inner_asset(net, 0x93, 3, 33_000),
            sample_inner_asset(net, 0x94, 4, 44_000),
        ];
        let cfg = p3a4_verifier_config();
        let w = INNER_VERIFIER_WIDTH;
        let slot_h = EXPECTED_INNER_VERIFIER_TRACE_HEIGHT;

        for n in 1..=MAX_P3A4_DIRECT_LEAVES {
            let entries = &all_entries[..n];
            let stmts: Vec<PrivateTransferStatement> = entries.iter().map(|(s, _)| s.clone()).collect();
            let (trace, root) = build_inner_verifier_trace_batch(net, entries).expect("batch trace");
            let expected_h = expected_p3a4_trace_height(n).expect("height");
            assert_eq!(trace.values.len(), expected_h * w);
            assert_eq!(root, compute_statements_merkle_root(net, &stmts).expect("root"));

            let pi_u32 = build_p3a4_public_inputs(net, n as u32, &root).expect("pi");
            let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
            let air = InnerVerifierAir::new_batch(net, &stmts).expect("air");
            assert_eq!(air.num_real_leaves, n);
            assert_eq!(air.num_slots, expected_p3a4_slot_count(n).unwrap());

            let dom = <crate::config::Pcs as Pcs<Challenge, crate::config::Challenger>>::natural_domain_for_degree(
                cfg.pcs(),
                expected_h,
            );
            let layout = AirLayout {
                main_width: air.width(),
                num_public_values: air.num_public_values(),
                num_periodic_columns: air.num_periodic_columns(),
                ..Default::default()
            };
            let log_q = get_log_num_quotient_chunks_for_domain::<Val, _>(&air, layout, dom, cfg.is_zk());
            assert_eq!(log_q, 2, "N={n} InnerVerifierAir must stay strictly log_q == 2");
            assert_eq!(eval_failures(&air, &trace, &pi), 0, "N={n} DebugFolder MUST have zero constraint failures");

            // Mutating `pis[3]` (`batch_count`) or `pis[4]` (`statements_merkle_root[0]`) MUST fail!
            let mut bad_pi_cnt = pi.clone();
            bad_pi_cnt[3] += Val::ONE;
            assert!(eval_failures(&air, &trace, &bad_pi_cnt) > 0, "N={n}: batch_count PI tamper must fail");
            let mut bad_pi_root = pi.clone();
            bad_pi_root[4] += Val::ONE;
            assert!(eval_failures(&air, &trace, &bad_pi_root) > 0, "N={n}: root PI tamper must fail");

            // Fold-specific witness tampers for N >= 2:
            if n >= 2 {
                let mut m = trace.clone();
                m.values[(slot_h + R_FOLD_0) * w + C_FOLD_LEFT] += Val::ONE;
                assert!(eval_failures(&air, &m, &pi) > 0, "N={n}: C_FOLD_LEFT tamper must fail");
                let mut m = trace.clone();
                m.values[(slot_h + R_FOLD_0) * w + C_FOLD_RIGHT] += Val::ONE;
                assert!(eval_failures(&air, &m, &pi) > 0, "N={n}: C_FOLD_RIGHT tamper must fail");
            }
            if n == 3 {
                // Padded slot 3 right input MUST be pinned to `empty_statement_node()`.
                let mut m = trace.clone();
                m.values[(3 * slot_h + R_FOLD_0) * w + C_RATE + 8] += Val::ONE;
                assert!(eval_failures(&air, &m, &pi) > 0, "N=3: padded empty_statement_node tamper must fail");
                let mut m = trace.clone();
                m.values[(3 * slot_h + R_FOLD_1) * w + C_FOLD_NODE01] += Val::ONE;
                assert!(eval_failures(&air, &m, &pi) > 0, "N=3: C_FOLD_NODE01 tamper must fail");
            }
            if n == 4 {
                // Slot 3 real inner proof check MUST be enforced.
                let mut m = trace.clone();
                m.values[(3 * slot_h + R_FINAL_OOD) * w + C_PER_COEFF_BO] += Val::ONE;
                assert!(eval_failures(&air, &m, &pi) > 0, "N=4: slot 3 OOD tamper must fail");
            }
        }
    }

    #[test]
    fn fold_tree_p3a4_e2e_n2_and_adversarial() {
        let _guard = P3A4_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let net = LedgerNetwork::Signet;
        let e0 = sample_inner_asset(net, 0xA1, 1, 15_000);
        let e1 = sample_inner_asset(net, 0xA2, 2, 25_000);
        let e2 = sample_inner_asset(net, 0xA3, 3, 35_000);
        let stmts2 = vec![e0.0.clone(), e1.0.clone()];

        // Fail-closed bounds: N = 0 and N = 5 rejected for P3A4 direct prove/verify,
        // while standalone statements Merkle root still supports N = 5.
        let five_entries = [e0.clone(), e1.clone(), e2.clone(), e0.clone(), e1.clone()];
        let five_stmts: Vec<PrivateTransferStatement> = five_entries.iter().map(|(s, _)| s.clone()).collect();
        assert!(compute_statements_merkle_root(net, &five_stmts).is_ok());
        assert_eq!(prove_p3a4_folded_batch(net, &[]), Err(LedgerError::InvalidPrivateStatement));
        assert_eq!(prove_p3a4_folded_batch(net, &five_entries), Err(LedgerError::InvalidPrivateStatement));
        assert_eq!(verify_p3a4_folded_batch(net, &[], b"P3A4"), Err(LedgerError::InvalidPrivateStatement));
        assert_eq!(verify_p3a4_folded_batch(net, &five_stmts, b"P3A4"), Err(LedgerError::InvalidPrivateStatement));

        let t0 = std::time::Instant::now();
        let proof_bytes = prove_p3a4_folded_batch(net, &[e0.clone(), e1.clone()])
            .expect("real P3A4 N=2 prove");
        let prove_ms = t0.elapsed().as_millis();
        assert_eq!(&proof_bytes[..4], b"P3A4");
        assert!(proof_bytes.len() <= MAX_P3A4_PROOF_BYTES);
        let decoded = decode_p3a4_proof(&proof_bytes, INNER_VERIFIER_WIDTH).expect("decode N=2");
        assert_eq!(decoded.batch_count, 2);
        assert_eq!(decoded.outer_proof.degree_bits, expected_p3a4_degree_bits(2).unwrap());

        let t1 = std::time::Instant::now();
        verify_p3a4_folded_batch(net, &stmts2, &proof_bytes).expect("real P3A4 N=2 verify");
        let verify_ms = t1.elapsed().as_millis();
        let approx_vb = (proof_bytes.len() + 3) / 4 + 120;
        println!(
            "P3A4 N=2 (K=2, deg={}) E2E: bytes={} ({:.1} KiB), prove_ms={prove_ms}, verify_ms={verify_ms}, approx_taproot_vb={approx_vb}",
            decoded.outer_proof.degree_bits,
            proof_bytes.len(),
            proof_bytes.len() as f64 / 1024.0,
        );

        // Adversarial negative test 1: Mutate statement [1] in an N = 2 batch -> verify MUST fail.
        let mut mutated_n2 = stmts2.clone();
        mutated_n2[1].delta_amount += 1;
        assert!(verify_p3a4_folded_batch(net, &mutated_n2, &proof_bytes).is_err());

        // Adversarial negative test 2: Swap statement [0] and [1] in an N = 2 batch -> verify MUST fail.
        let swapped_n2 = vec![stmts2[1].clone(), stmts2[0].clone()];
        assert!(verify_p3a4_folded_batch(net, &swapped_n2, &proof_bytes).is_err());

        // Adversarial negative test 3: Mutate statements_merkle_root, batch_count, and degree_bits in header -> MUST fail.
        // Header: magic[0..4], version[4], net[5], batch_count[6..10], root[10..42], dom_lo[42..44], dom_hi[44..46], degree_bits[46].
        let mut bad_root = proof_bytes.clone();
        bad_root[10] ^= 0x01;
        assert!(verify_p3a4_folded_batch(net, &stmts2, &bad_root).is_err());

        let mut bad_batch_count = proof_bytes.clone();
        bad_batch_count[6] = 3; // claims N=3 with degree_bits=16 (expected 17)
        assert!(decode_p3a4_proof(&bad_batch_count, INNER_VERIFIER_WIDTH).is_err());
        assert!(verify_p3a4_folded_batch(net, &[e0.0.clone(), e1.0.clone(), e2.0.clone()], &bad_batch_count).is_err());

        let mut bad_deg_bits = proof_bytes.clone();
        bad_deg_bits[46] = (expected_p3a4_degree_bits(2).unwrap() + 1) as u8;
        assert!(decode_p3a4_proof(&bad_deg_bits, INNER_VERIFIER_WIDTH).is_err());
        assert!(verify_p3a4_folded_batch(net, &stmts2, &bad_deg_bits).is_err());

        // Adversarial negative test 4: Tampered inner proof for leaf 1 in an N = 2 batch -> prove MUST reject.
        let mut tampered_inner_1 = e1.1.clone();
        let mid = tampered_inner_1.len() / 2;
        tampered_inner_1[mid] ^= 0x01;
        assert!(prove_p3a4_folded_batch(net, &[e0.clone(), (e1.0.clone(), tampered_inner_1)]).is_err());
        // Mismatched statement/proof for leaf 1 (valid proof for e2 paired with e1's statement):
        assert!(prove_p3a4_folded_batch(net, &[e0, (e1.0, e2.1)]).is_err());
    }

    #[test]
    fn fold_tree_p3a4_e2e_n3_odd_padded_and_smuggle_reject() {
        let _guard = P3A4_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let net = LedgerNetwork::Signet;
        let e0 = sample_inner_asset(net, 0xB1, 1, 15_000);
        let e1 = sample_inner_asset(net, 0xB2, 2, 25_000);
        let e2 = sample_inner_asset(net, 0xB3, 3, 35_000);
        let e3 = sample_inner_asset(net, 0xB4, 4, 45_000);
        let stmts3 = vec![e0.0.clone(), e1.0.clone(), e2.0.clone()];
        let stmts4 = vec![e0.0.clone(), e1.0.clone(), e2.0.clone(), e3.0.clone()];

        let t0 = std::time::Instant::now();
        let proof_bytes = prove_p3a4_folded_batch(net, &[e0, e1, e2])
            .expect("real P3A4 N=3 (odd padded K=4) prove");
        let prove_ms = t0.elapsed().as_millis();
        assert_eq!(&proof_bytes[..4], b"P3A4");
        assert!(proof_bytes.len() <= MAX_P3A4_PROOF_BYTES);
        let decoded = decode_p3a4_proof(&proof_bytes, INNER_VERIFIER_WIDTH).expect("decode N=3");
        assert_eq!(decoded.batch_count, 3);
        assert_eq!(decoded.outer_proof.degree_bits, expected_p3a4_degree_bits(3).unwrap());

        let t1 = std::time::Instant::now();
        verify_p3a4_folded_batch(net, &stmts3, &proof_bytes).expect("real P3A4 N=3 verify");
        let verify_ms = t1.elapsed().as_millis();
        let approx_vb = (proof_bytes.len() + 3) / 4 + 120;
        println!(
            "P3A4 N=3 (K=4, deg={}) E2E: bytes={} ({:.1} KiB), prove_ms={prove_ms}, verify_ms={verify_ms}, approx_taproot_vb={approx_vb}",
            decoded.outer_proof.degree_bits,
            proof_bytes.len(),
            proof_bytes.len() as f64 / 1024.0,
        );

        // Adversarial negative test 5: N = 3 proof MUST NOT verify against N = 4 statements
        // (padded slot 3 cannot smuggle an unverified 4th statement!).
        assert!(verify_p3a4_folded_batch(net, &stmts4, &proof_bytes).is_err());
        // Even if an attacker edits header `batch_count` 3 -> 4 (same degree_bits=17!) AND replaces header root with root4:
        let mut smuggled = proof_bytes.clone();
        smuggled[6] = 4;
        let root4 = compute_statements_merkle_root(net, &stmts4).unwrap();
        for (i, limb) in root4.iter().enumerate() {
            smuggled[10 + i * 4..14 + i * 4].copy_from_slice(&limb.as_canonical_u32().to_le_bytes());
        }
        assert!(verify_p3a4_folded_batch(net, &stmts4, &smuggled).is_err());
        // Mutating statement [2] or swapping [1]/[2] MUST fail.
        let mut mutated_n3 = stmts3.clone();
        mutated_n3[2].delta_amount += 1;
        assert!(verify_p3a4_folded_batch(net, &mutated_n3, &proof_bytes).is_err());
        let swapped_n3 = vec![stmts3[0].clone(), stmts3[2].clone(), stmts3[1].clone()];
        assert!(verify_p3a4_folded_batch(net, &swapped_n3, &proof_bytes).is_err());
    }

    #[test]
    fn fold_tree_p3a4_e2e_n4_and_adversarial() {
        let _guard = P3A4_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let net = LedgerNetwork::Signet;
        let e0 = sample_inner_asset(net, 0xC1, 1, 15_000);
        let e1 = sample_inner_asset(net, 0xC2, 2, 25_000);
        let e2 = sample_inner_asset(net, 0xC3, 3, 35_000);
        let e3 = sample_inner_asset(net, 0xC4, 4, 45_000);
        let stmts4 = vec![e0.0.clone(), e1.0.clone(), e2.0.clone(), e3.0.clone()];

        let t0 = std::time::Instant::now();
        let proof_bytes = prove_p3a4_folded_batch(net, &[e0, e1, e2, e3])
            .expect("real P3A4 N=4 (K=4) prove");
        let prove_ms = t0.elapsed().as_millis();
        assert_eq!(&proof_bytes[..4], b"P3A4");
        assert!(proof_bytes.len() <= MAX_P3A4_PROOF_BYTES);
        let decoded = decode_p3a4_proof(&proof_bytes, INNER_VERIFIER_WIDTH).expect("decode N=4");
        assert_eq!(decoded.batch_count, 4);
        assert_eq!(decoded.outer_proof.degree_bits, expected_p3a4_degree_bits(4).unwrap());

        let t1 = std::time::Instant::now();
        verify_p3a4_folded_batch(net, &stmts4, &proof_bytes).expect("real P3A4 N=4 verify");
        let verify_ms = t1.elapsed().as_millis();
        let approx_vb = (proof_bytes.len() + 3) / 4 + 120;
        println!(
            "P3A4 N=4 (K=4, deg={}) E2E: bytes={} ({:.1} KiB), prove_ms={prove_ms}, verify_ms={verify_ms}, approx_taproot_vb={approx_vb}",
            decoded.outer_proof.degree_bits,
            proof_bytes.len(),
            proof_bytes.len() as f64 / 1024.0,
        );

        // N = 4 proof MUST NOT verify against N = 3 statements (even if header edited to 3 + root3).
        assert!(verify_p3a4_folded_batch(net, &stmts4[..3], &proof_bytes).is_err());
        let mut dropped = proof_bytes.clone();
        dropped[6] = 3;
        let root3 = compute_statements_merkle_root(net, &stmts4[..3]).unwrap();
        for (i, limb) in root3.iter().enumerate() {
            dropped[10 + i * 4..14 + i * 4].copy_from_slice(&limb.as_canonical_u32().to_le_bytes());
        }
        assert!(verify_p3a4_folded_batch(net, &stmts4[..3], &dropped).is_err());
        // Mutating leaf [3] or swapping [2]/[3] MUST fail.
        let mut mutated_n4 = stmts4.clone();
        mutated_n4[3].delta_amount += 1;
        assert!(verify_p3a4_folded_batch(net, &mutated_n4, &proof_bytes).is_err());
        let swapped_n4 = vec![stmts4[0].clone(), stmts4[1].clone(), stmts4[3].clone(), stmts4[2].clone()];
        assert!(verify_p3a4_folded_batch(net, &swapped_n4, &proof_bytes).is_err());
    }
}
