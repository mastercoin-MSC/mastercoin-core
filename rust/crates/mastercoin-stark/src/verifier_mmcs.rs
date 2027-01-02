//! P3A4 Phase 2: full `26 × 7` MMCS leaf-hash and positional Merkle path
//! verification for inner `P3I3` (`Poseidon2BabyBear<24>`-FRI) proofs —
//! closing Soundness Gap #2 from issue #1151.
//!
//! # What this verifies
//!
//! For one `P3I3` inner proof (`BatchTransferAir`, `N = 1`, `degree_bits = 10`,
//! `log_blowup = 5`, `num_queries = 26`, `log_arities = [3, 3, 3, 1]`), there
//! are **7** `MerkleTreeHidingMmcs` trees (`SALT_ELEMS = 4`, `DIGEST_ELEMS = 8`,
//! `cap_height = 0`) using:
//! - Leaf hash: `PaddingFreeSponge<Poseidon2BabyBear<24>, 24, 16, 8>` (overwrite
//!   mode: partial final blocks preserve `prev_state[k..16]` and capacity
//!   `prev_state[16..24]`).
//! - Internal 2-to-1 compression:
//!   `TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24>`.
//!
//! Tree geometry (all `26 × 7 = 182` openings):
//! - Tree 0 (`random`):          depth `15`, shift `0`,  1 mat × `(10 + 4)`  =  `14` elems (`1` sponge perm)
//! - Tree 1 (`trace`):           depth `15`, shift `0`,  1 mat × `(153 + 4)` = `157` elems (`10` sponge perms)
//! - Tree 2 (`quotient_chunks`): depth `15`, shift `0`,  8 mat × `(10 + 4)`  = `112` elems (`7` sponge perms)
//! - Tree 3 (`fri_commit_0`):    depth `12`, shift `3`,  1 mat × `(40 + 4)`  =  `44` elems (`3` sponge perms)
//! - Tree 4 (`fri_commit_1`):    depth `9`,  shift `6`,  1 mat × `(40 + 4)`  =  `44` elems (`3` sponge perms)
//! - Tree 5 (`fri_commit_2`):    depth `6`,  shift `9`,  1 mat × `(40 + 4)`  =  `44` elems (`3` sponge perms)
//! - Tree 6 (`fri_commit_3`):    depth `5`,  shift `10`, 1 mat × `(10 + 4)`  =  `14` elems (`1` sponge perm)
//!
//! Total `Poseidon2BabyBear<24>` permutations per inner proof:
//! - Leaf hashing: `26 × (1 + 10 + 7 + 3 + 3 + 3 + 1) = 728` perms (`3,640` rows)
//! - Merkle paths: `26 × (15 + 15 + 15 + 12 + 9 + 6 + 5) = 2,002` perms (`10,010` rows)
//! - Grand total:  `2,730` perms (`13,650` rows at 5 rows/perm)
//!
//! # Soundness boundary
//!
//! [`verify_all_p3i3_mmcs_openings`] does **not** delegate to
//! `p3_uni_stark::verify`, `input_mmcs.verify_multi_batch`, or
//! `params.mmcs.verify_multi_batch`. It replays the `DuplexChallenger`
//! transcript to derive `(alpha, zeta, pcs_alpha, fri_betas, query_indices)`
//! directly from `(network, statement, proof)`, then independently hashes
//! every leaf via `PaddingFreeSponge`, computes the reduced openings and
//! FRI commit-phase leaf rows, expands and authenticates all 7 pruned binary
//! frontiers, checks duplicate-query preimage consistency and exact pruned
//! sibling counts, and checks every positional direction bit `(leaf_index >>
//! level) & 1` and Merkle path against the 7 committed roots.

use std::collections::BTreeMap;

use crate::batch_air::{generate_perm_rows, BatchTransferAir, P_COLS, WIDTH};
use crate::config::{Challenge, Val};
use crate::ext5_air::basis_to_challenge;
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{
    inner_verifier_config, InnerChallenger, InnerConfig, InnerStarkProof,
};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, BATCH_FRI_LOG_BLOWUP, BATCH_FRI_LOG_FINAL_POLY_LEN,
    BATCH_FRI_MAX_LOG_ARITY, BATCH_FRI_NUM_QUERIES, BATCH_FRI_QUERY_POW_BITS,
    EXPECTED_INNER_PROOF_DEGREE_BITS, EXTENSION_DEGREE, MAX_INNER_STARK_PROOF_BYTES,
    NUM_RANDOM_CODEWORDS, ZK_DEGREE_BITS_OFFSET,
};
use crate::air::W;
use crate::poseidon2::{permute, Poseidon2State};
use crate::poseidon2_merkle_air::{fold_truncated_merkle_path, truncated_poseidon2_compress};
use crate::public_inputs::validate_statement_shape;
use crate::recursive_aggregator::{
    EXPECTED_INNER_FRI_LOG_ARITIES, EXPECTED_INNER_MERKLE_DEPTH, EXPECTED_INNER_QUOTIENT_CHUNKS,
};
use crate::recursive_fri_air::tree_fold_native;
use crate::recursive_sponge_air::SPONGE_RATE;
use mastercoin_ledger_core::{LedgerError, LedgerNetwork, PrivateTransferStatement};
use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_commit::{CommitmentOpening, Pcs, PolynomialSpace};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};
use p3_fri::{
    fold_schedule, FriParameters, FriShape, PcsShape, PcsVerifierTranscript,
    VerifierTranscript as FriVerifierTranscript,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, StarkGenericConfig, StarkShape,
    StarkVerifierTranscript,
};

/// Number of input commitment trees in a `P3I3` proof (`random`, `trace`, `quotient_chunks`).
pub const MMCS_NUM_INPUT_TREES: usize = 3;

/// Number of FRI commit-phase trees in a `P3I3` proof (`log_arities = [3, 3, 3, 1]`).
pub const MMCS_NUM_COMMIT_TREES: usize = 4;

/// Total MMCS trees per `P3I3` inner proof (`3` input + `4` commit-phase).
pub const MMCS_NUM_TREES: usize = MMCS_NUM_INPUT_TREES + MMCS_NUM_COMMIT_TREES;

/// Total query-tree openings verified per `P3I3` inner proof (`26 × 7 = 182`).
pub const MMCS_TOTAL_OPENINGS: usize = BATCH_FRI_NUM_QUERIES * MMCS_NUM_TREES;

/// Hiding salt elements appended per matrix row by `InnerValMmcs`.
pub const MMCS_HIDING_SALT_LEN: usize = 4;

/// Frozen Merkle depths for all 7 `P3I3` trees: 3 input (15) + 4 commit-phase (12/9/6/5).
pub const MMCS_TREE_DEPTHS: [usize; MMCS_NUM_TREES] = [
    EXPECTED_INNER_MERKLE_DEPTH,
    EXPECTED_INNER_MERKLE_DEPTH,
    EXPECTED_INNER_MERKLE_DEPTH,
    12,
    9,
    6,
    5,
];

/// Right-shift applied to `query_indices[q]` to obtain the positional leaf index in each tree.
pub const MMCS_TREE_INDEX_SHIFTS: [u32; MMCS_NUM_TREES] = [0, 0, 0, 3, 6, 9, 10];

/// Exact unsalted matrix row widths committed in each of the 3 input trees
/// (after `HidingFriPcs` appends `NUM_RANDOM_CODEWORDS = 5` blinding columns).
const RANDOM_MAT_WIDTH: usize = EXTENSION_DEGREE + NUM_RANDOM_CODEWORDS; // 10
const TRACE_MAT_WIDTH: usize = WIDTH + NUM_RANDOM_CODEWORDS; // 153
const QUOTIENT_MAT_WIDTH: usize = EXTENSION_DEGREE + NUM_RANDOM_CODEWORDS; // 10

/// Exact flattened leaf preimage length (in `Val` elements, including hiding salts)
/// for each of the 7 `P3I3` MMCS trees.
pub const MMCS_LEAF_PREIMAGE_LENS: [usize; MMCS_NUM_TREES] = [
    RANDOM_MAT_WIDTH + MMCS_HIDING_SALT_LEN,                                    // 14
    TRACE_MAT_WIDTH + MMCS_HIDING_SALT_LEN,                                     // 157
    EXPECTED_INNER_QUOTIENT_CHUNKS * (QUOTIENT_MAT_WIDTH + MMCS_HIDING_SALT_LEN), // 112
    (1 << EXPECTED_INNER_FRI_LOG_ARITIES[0]) * EXTENSION_DEGREE + MMCS_HIDING_SALT_LEN, // 44
    (1 << EXPECTED_INNER_FRI_LOG_ARITIES[1]) * EXTENSION_DEGREE + MMCS_HIDING_SALT_LEN, // 44
    (1 << EXPECTED_INNER_FRI_LOG_ARITIES[2]) * EXTENSION_DEGREE + MMCS_HIDING_SALT_LEN, // 44
    (1 << EXPECTED_INNER_FRI_LOG_ARITIES[3]) * EXTENSION_DEGREE + MMCS_HIDING_SALT_LEN, // 14
];

/// Exact `Poseidon2BabyBear<24>` leaf-hash permutation count per opening for each tree.
pub const MMCS_LEAF_HASH_PERMS_PER_OPENING: [usize; MMCS_NUM_TREES] = [
    MMCS_LEAF_PREIMAGE_LENS[0].div_ceil(SPONGE_RATE), // 1
    MMCS_LEAF_PREIMAGE_LENS[1].div_ceil(SPONGE_RATE), // 10
    MMCS_LEAF_PREIMAGE_LENS[2].div_ceil(SPONGE_RATE), // 7
    MMCS_LEAF_PREIMAGE_LENS[3].div_ceil(SPONGE_RATE), // 3
    MMCS_LEAF_PREIMAGE_LENS[4].div_ceil(SPONGE_RATE), // 3
    MMCS_LEAF_PREIMAGE_LENS[5].div_ceil(SPONGE_RATE), // 3
    MMCS_LEAF_PREIMAGE_LENS[6].div_ceil(SPONGE_RATE), // 1
];

// Side-column layout for witness rows emitted by `build_mmcs_verification_trace`
// (designed to drop directly into `InnerVerifierAir`'s shared 5-row
// `Poseidon2BabyBear<24>` lane, where cols `0..P_COLS` hold `generate_perm_rows`
// and side registers sit on phase 0 matching `poseidon2_merkle_air.rs` and
// `recursive_sponge_air.rs`).
pub const MMCS_MODE_PAD: u32 = 0;
pub const MMCS_MODE_LEAF_HASH: u32 = 1;
pub const MMCS_MODE_MERKLE: u32 = 2;

pub const MM_MODE: usize = P_COLS; // [1] 0=pad, 1=leaf_hash, 2=merkle
pub const MM_TREE: usize = MM_MODE + 1; // [1] 0..7
pub const MM_QUERY: usize = MM_TREE + 1; // [1] 0..26
pub const MM_STEP: usize = MM_QUERY + 1; // [1] sponge block idx or Merkle level
pub const MM_IS_FIRST: usize = MM_STEP + 1; // [1] block 0 or level 0
pub const MM_IS_LAST: usize = MM_IS_FIRST + 1; // [1] final block or final level
pub const MM_IS_RIGHT: usize = MM_IS_LAST + 1; // [1] (leaf_index >> level) & 1 on Merkle steps
pub const MM_NUM_ABS: usize = MM_IS_RIGHT + 1; // [1] 1..=16 absorbed elems on LeafHash steps
pub const MM_LEAF_INDEX: usize = MM_NUM_ABS + 1; // [1] tree-shifted positional leaf index
pub const MM_PREV_OR_CUR: usize = MM_LEAF_INDEX + 1; // [24] prev_state (leaf_hash) or cur||sib||0 (merkle)
pub const MM_RATE: usize = MM_PREV_OR_CUR + W; // [16] rate_input[0..16] on leaf_hash
pub const MMCS_TRACE_WIDTH: usize = MM_RATE + SPONGE_RATE;

const _: () = assert!(MMCS_TRACE_WIDTH == 169);
const _: () = assert!(MMCS_TOTAL_OPENINGS == 182);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[0] == 14);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[1] == 157);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[2] == 112);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[3] == 44);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[4] == 44);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[5] == 44);
const _: () = assert!(MMCS_LEAF_PREIMAGE_LENS[6] == 14);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[0] == 1);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[1] == 10);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[2] == 7);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[3] == 3);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[4] == 3);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[5] == 3);
const _: () = assert!(MMCS_LEAF_HASH_PERMS_PER_OPENING[6] == 1);

/// Fully expanded positional leaf-hash + Merkle authentication witness
/// for one `(tree_idx, query_idx)` opening out of the `26 × 7 = 182`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmcsOpeningWitness {
    pub tree_idx: usize,
    pub query_idx: usize,
    pub depth: usize,
    pub leaf_index: u32,
    pub leaf_preimage: Vec<Val>,
    pub leaf_hash: [Val; 8],
    pub root: [Val; 8],
    /// `(sibling_digest, is_right_child)` bottom-up from level `0` to `depth - 1`.
    pub steps: Vec<([Val; 8], bool)>,
}

/// Verified `26 × 7 = 182` MMCS opening set bound to one inner `P3I3` proof's
/// squeezed `query_indices[0..26]` and 7 Merkle roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P3i3MmcsVerification {
    pub query_indices: [usize; BATCH_FRI_NUM_QUERIES],
    pub roots: [[Val; 8]; MMCS_NUM_TREES],
    /// Tree-major ordering: `openings[tree_idx * 26 + query_idx]`.
    pub openings: Vec<MmcsOpeningWitness>,
}

impl P3i3MmcsVerification {
    /// Look up the verified opening for `(tree_idx, query_idx)`.
    pub fn opening(&self, tree_idx: usize, query_idx: usize) -> Option<&MmcsOpeningWitness> {
        if tree_idx >= MMCS_NUM_TREES || query_idx >= BATCH_FRI_NUM_QUERIES {
            return None;
        }
        self.openings.get(tree_idx * BATCH_FRI_NUM_QUERIES + query_idx)
    }
}

/// Mode selector for one 5-row `Poseidon2BabyBear<24>` step in
/// [`MmcsVerificationTrace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmcsStepKind {
    LeafHash,
    MerkleCompress,
}

/// Structured witness metadata plus exact 5-row `Poseidon2BabyBear<24>` columns
/// for one permutation step, ready for `InnerVerifierAir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmcsTraceStep {
    pub kind: MmcsStepKind,
    pub tree_idx: u8,
    pub query_idx: u8,
    pub step_idx: u8,
    pub is_first: bool,
    pub is_last: bool,
    pub is_right: bool,
    pub num_absorbed: u8,
    pub leaf_index: u32,
    pub prev_state: Poseidon2State,
    pub rate_input: [Val; SPONGE_RATE],
    pub cur_digest: [Val; 8],
    pub sib_digest: [Val; 8],
    pub out_state: Poseidon2State,
    pub perm_rows: [[Val; P_COLS]; 5],
}

/// Complete MMCS witness trace ready to embed into `InnerVerifierAir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmcsVerificationTrace {
    pub total_leaf_hash_perms: usize,
    pub total_merkle_perms: usize,
    pub steps: Vec<MmcsTraceStep>,
    /// Flat row-major matrix of width [`MMCS_TRACE_WIDTH`] (`169`) and height
    /// `steps.len() * 5` (exact 5 rows per `Poseidon2BabyBear<24>` permutation).
    pub matrix: RowMajorMatrix<Val>,
}

/// Exact `PaddingFreeSponge<Poseidon2BabyBear<24>, 24, 16, 8>` hash matching
/// `InnerFieldHash::hash_iter` in `p3-symmetric = "=0.8.0"`.
///
/// Overwrite mode: each block overwrites `state[0..k]` (`k = min(remaining, 16)`).
/// When the final block is partial (`0 < k < 16`), `state[k..16]` retains the
/// previous permutation output (NOT zero) before permuting.
pub fn padding_free_sponge_hash(input: &[Val]) -> [Val; 8] {
    let mut state: Poseidon2State = [Val::ZERO; W];
    let mut pos = 0usize;
    while pos < input.len() {
        let take = (input.len() - pos).min(SPONGE_RATE);
        state[..take].copy_from_slice(&input[pos..pos + take]);
        state = permute(&state);
        pos += take;
    }
    core::array::from_fn(|i| state[i])
}

/// Verify one expanded [`MmcsOpeningWitness`] standalone against its pinned
/// `(expected_root, expected_depth, expected_leaf_index, expected_preimage_len)`.
pub fn verify_single_mmcs_opening(
    opening: &MmcsOpeningWitness,
    expected_root: &[Val; 8],
    expected_depth: usize,
    expected_leaf_index: u32,
) -> Result<(), LedgerError> {
    if opening.tree_idx >= MMCS_NUM_TREES
        || opening.query_idx >= BATCH_FRI_NUM_QUERIES
        || expected_depth == 0
        || expected_depth != MMCS_TREE_DEPTHS[opening.tree_idx]
        || opening.depth != expected_depth
        || opening.steps.len() != expected_depth
        || opening.leaf_index != expected_leaf_index
        || (expected_depth < 32 && (expected_leaf_index >> expected_depth) != 0)
        || opening.leaf_preimage.len() != MMCS_LEAF_PREIMAGE_LENS[opening.tree_idx]
        || opening.root != *expected_root
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let computed_leaf = padding_free_sponge_hash(&opening.leaf_preimage);
    if computed_leaf != opening.leaf_hash {
        return Err(LedgerError::InvalidStarkProof);
    }

    for (lvl, &(_, is_right)) in opening.steps.iter().enumerate() {
        let expected_right = ((expected_leaf_index >> lvl) & 1) == 1;
        if is_right != expected_right {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    let computed_root = fold_truncated_merkle_path(&computed_leaf, &opening.steps);
    if computed_root != *expected_root {
        return Err(LedgerError::InvalidStarkProof);
    }

    Ok(())
}

/// Verify every single one of the `26 × 7 = 182` openings in a
/// [`P3i3MmcsVerification`] witness against its `query_indices[0..26]` and 7 roots.
pub fn verify_mmcs_verification_witness(
    witness: &P3i3MmcsVerification,
) -> Result<(), LedgerError> {
    if witness.openings.len() != MMCS_TOTAL_OPENINGS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let max_domain = 1usize << EXPECTED_INNER_MERKLE_DEPTH;
    for &q_idx in &witness.query_indices {
        if q_idx >= max_domain {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    for tree_idx in 0..MMCS_NUM_TREES {
        let depth = MMCS_TREE_DEPTHS[tree_idx];
        let shift = MMCS_TREE_INDEX_SHIFTS[tree_idx];
        let root = &witness.roots[tree_idx];
        for query_idx in 0..BATCH_FRI_NUM_QUERIES {
            let op = &witness.openings[tree_idx * BATCH_FRI_NUM_QUERIES + query_idx];
            if op.tree_idx != tree_idx || op.query_idx != query_idx {
                return Err(LedgerError::InvalidStarkProof);
            }
            let expected_leaf_index = u32::try_from(witness.query_indices[query_idx] >> shift)
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            verify_single_mmcs_opening(op, root, depth, expected_leaf_index)?;
        }
    }
    Ok(())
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

fn extract_single_root(cap: &MerkleCap<Val, [Val; 8]>) -> Result<[Val; 8], LedgerError> {
    let roots = cap.roots();
    if roots.len() != 1 {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(roots[0])
}

fn inner_fri_params_for_transcript(
) -> FriParameters<crate::inner_config::InnerChallengeMmcs> {
    use crate::inner_config::{
        InnerChallengeMmcs, InnerCompress, InnerFieldHash, InnerValMmcs,
    };
    use p3_baby_bear::default_babybear_poseidon2_24;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    let perm = default_babybear_poseidon2_24();
    let hash = InnerFieldHash::new(perm.clone());
    let compress = InnerCompress::new(perm);
    let val_mmcs = InnerValMmcs::new(hash, compress, 0, StdRng::seed_from_u64(0));
    FriParameters {
        log_blowup: BATCH_FRI_LOG_BLOWUP,
        log_final_poly_len: BATCH_FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: BATCH_FRI_MAX_LOG_ARITY,
        num_queries: BATCH_FRI_NUM_QUERIES,
        batch_proof_of_work_bits: crate::params::BATCH_FRI_BATCH_POW_BITS,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: BATCH_FRI_QUERY_POW_BITS,
        mmcs: InnerChallengeMmcs::new(val_mmcs),
    }
}

/// Expand and verify one pure binary pruned Merkle tree (`cap_height = 0`,
/// equal-height matrices) directly using `padding_free_sponge_hash` and
/// `truncated_poseidon2_compress`.
///
/// Enforces:
/// - exact count of queries (`26`),
/// - exact preimage length for `tree_idx`,
/// - strict duplicate-query preimage and hash equality,
/// - exact pruned sibling count (`cursor == pruned_siblings.len()`),
/// - exact root match (`cur == [(0, expected_root)]`),
/// - per-query direction bits matching `(leaf_index >> lvl) & 1`.
fn verify_and_expand_pruned_tree(
    tree_idx: usize,
    tree_indices: &[usize; BATCH_FRI_NUM_QUERIES],
    preimages: Vec<Vec<Val>>,
    pruned_siblings: &[[Val; 8]],
    expected_root: [Val; 8],
) -> Result<Vec<MmcsOpeningWitness>, LedgerError> {
    let depth = MMCS_TREE_DEPTHS[tree_idx];
    let expected_preimage_len = MMCS_LEAF_PREIMAGE_LENS[tree_idx];
    if preimages.len() != BATCH_FRI_NUM_QUERIES {
        return Err(LedgerError::InvalidStarkProof);
    }
    let max_leaves = 1usize << depth;

    let mut leaf_hashes: Vec<[Val; 8]> = Vec::with_capacity(BATCH_FRI_NUM_QUERIES);
    let mut leaf_by_index: BTreeMap<usize, (usize, [Val; 8])> = BTreeMap::new();
    for q in 0..BATCH_FRI_NUM_QUERIES {
        let idx = tree_indices[q];
        if idx >= max_leaves || preimages[q].len() != expected_preimage_len {
            return Err(LedgerError::InvalidStarkProof);
        }
        let h = padding_free_sponge_hash(&preimages[q]);
        if let Some(&(prev_q, prev_h)) = leaf_by_index.get(&idx) {
            if prev_h != h || preimages[prev_q] != preimages[q] {
                return Err(LedgerError::InvalidStarkProof);
            }
        } else {
            leaf_by_index.insert(idx, (q, h));
        }
        leaf_hashes.push(h);
    }

    let mut cur: Vec<(usize, [Val; 8])> =
        leaf_by_index.iter().map(|(&idx, &(_, h))| (idx, h)).collect();
    let mut members: Vec<Vec<usize>> = cur.iter().map(|&(idx, _)| vec![idx]).collect();
    let mut steps_by_index: BTreeMap<usize, Vec<([Val; 8], bool)>> = leaf_by_index
        .keys()
        .map(|&idx| (idx, Vec::with_capacity(depth)))
        .collect();

    let mut cursor = 0usize;
    for _lvl in 0..depth {
        let mut next: Vec<(usize, [Val; 8])> = Vec::with_capacity(cur.len());
        let mut next_members: Vec<Vec<usize>> = Vec::with_capacity(cur.len());
        let mut i = 0usize;
        while i < cur.len() {
            let parent = cur[i].0 / 2;
            let mut end = i;
            while end < cur.len() && cur[end].0 / 2 == parent {
                end += 1;
            }
            let group = &cur[i..end];
            let group_members = &members[i..end];
            let (left, right) = if group.len() == 2 {
                if group[0].0 % 2 != 0 || group[1].0 != group[0].0 + 1 {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for &leaf in &group_members[0] {
                    steps_by_index
                        .get_mut(&leaf)
                        .ok_or(LedgerError::InvalidStarkProof)?
                        .push((group[1].1, false));
                }
                for &leaf in &group_members[1] {
                    steps_by_index
                        .get_mut(&leaf)
                        .ok_or(LedgerError::InvalidStarkProof)?
                        .push((group[0].1, true));
                }
                (group[0].1, group[1].1)
            } else if group.len() == 1 {
                let sib = *pruned_siblings
                    .get(cursor)
                    .ok_or(LedgerError::InvalidStarkProof)?;
                cursor += 1;
                if group[0].0 % 2 == 0 {
                    for &leaf in &group_members[0] {
                        steps_by_index
                            .get_mut(&leaf)
                            .ok_or(LedgerError::InvalidStarkProof)?
                            .push((sib, false));
                    }
                    (group[0].1, sib)
                } else {
                    for &leaf in &group_members[0] {
                        steps_by_index
                            .get_mut(&leaf)
                            .ok_or(LedgerError::InvalidStarkProof)?
                            .push((sib, true));
                    }
                    (sib, group[0].1)
                }
            } else {
                return Err(LedgerError::InvalidStarkProof);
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

    if cursor != pruned_siblings.len()
        || cur.len() != 1
        || cur[0].0 != 0
        || cur[0].1 != expected_root
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let mut out = Vec::with_capacity(BATCH_FRI_NUM_QUERIES);
    for (q, preimage) in preimages.into_iter().enumerate() {
        let leaf_index_usize = tree_indices[q];
        let leaf_index =
            u32::try_from(leaf_index_usize).map_err(|_| LedgerError::InvalidStarkProof)?;
        let steps = steps_by_index
            .get(&leaf_index_usize)
            .ok_or(LedgerError::InvalidStarkProof)?
            .clone();
        let witness = MmcsOpeningWitness {
            tree_idx,
            query_idx: q,
            depth,
            leaf_index,
            leaf_preimage: preimage,
            leaf_hash: leaf_hashes[q],
            root: expected_root,
            steps,
        };
        // Re-check standalone bit-pinning and path folding invariant.
        verify_single_mmcs_opening(&witness, &expected_root, depth, leaf_index)?;
        out.push(witness);
    }
    Ok(out)
}

/// Build flattened `rows[m] || salts[q][m]` preimages for one input batch
/// while strictly pinning matrix count, row widths, and salt widths.
fn build_input_batch_preimages(
    batch: &p3_fri::BatchMultiOpening<Val, crate::inner_config::InnerValMmcs>,
    expected_mat_widths: &[usize],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let (salts, _pruned) = &batch.opening_proof;
    if batch.opened_values.len() != BATCH_FRI_NUM_QUERIES || salts.len() != BATCH_FRI_NUM_QUERIES {
        return Err(LedgerError::InvalidStarkProof);
    }
    let expected_mats = expected_mat_widths.len();
    let total_len: usize = expected_mat_widths
        .iter()
        .map(|&w| w + MMCS_HIDING_SALT_LEN)
        .sum();
    let mut preimages = Vec::with_capacity(BATCH_FRI_NUM_QUERIES);
    for q in 0..BATCH_FRI_NUM_QUERIES {
        let rows = &batch.opened_values[q];
        let salt_rows = &salts[q];
        if rows.len() != expected_mats || salt_rows.len() != expected_mats {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut buf = Vec::with_capacity(total_len);
        for m in 0..expected_mats {
            if rows[m].len() != expected_mat_widths[m] || salt_rows[m].len() != MMCS_HIDING_SALT_LEN
            {
                return Err(LedgerError::InvalidStarkProof);
            }
            buf.extend(rows[m].iter().copied());
            buf.extend(salt_rows[m].iter().copied());
        }
        preimages.push(buf);
    }
    Ok(preimages)
}

/// Compute the 26 initial FRI reduced openings directly from authenticated
/// input batch rows, matching `p3-fri = "=0.8.0"` `open_inputs` without
/// calling `input_mmcs.verify_multi_batch`.
fn compute_reduced_openings(
    claims: &[CommitmentOpening<
        Challenge,
        MerkleCap<Val, [Val; 8]>,
        TwoAdicMultiplicativeCoset<Val>,
    >],
    input_openings: &[p3_fri::BatchMultiOpening<Val, crate::inner_config::InnerValMmcs>],
    query_indices: &[usize; BATCH_FRI_NUM_QUERIES],
    pcs_alpha: Challenge,
) -> Result<[Challenge; BATCH_FRI_NUM_QUERIES], LedgerError> {
    let log_height = EXPECTED_INNER_MERKLE_DEPTH;
    let two_adic_gen = Val::two_adic_generator(log_height);

    // Precompute ladder length and alpha powers across all (batch, matrix, point, col).
    let mut total_cols = 0usize;
    for claim in claims {
        for mat in &claim.matrices {
            for pt in &mat.points {
                total_cols = total_cols
                    .checked_add(pt.values.len())
                    .ok_or(LedgerError::InvalidStarkProof)?;
            }
        }
    }
    let mut alpha_powers = Vec::with_capacity(total_cols);
    let mut p = Challenge::ONE;
    for _ in 0..total_cols {
        alpha_powers.push(p);
        p *= pcs_alpha;
    }

    // Precompute (offset, sum_i alpha^(offset + i) * p_i(z)) per opening point.
    let mut reductions: Vec<(usize, Challenge)> = Vec::new();
    let mut offset = 0usize;
    for claim in claims {
        for mat in &claim.matrices {
            for pt in &mat.points {
                let mut sum_at_z = Challenge::ZERO;
                for (i, &val_z) in pt.values.iter().enumerate() {
                    sum_at_z += alpha_powers[offset + i] * val_z;
                }
                reductions.push((offset, sum_at_z));
                offset += pt.values.len();
            }
        }
    }

    let mut out = [Challenge::ZERO; BATCH_FRI_NUM_QUERIES];
    for q in 0..BATCH_FRI_NUM_QUERIES {
        let rev_idx = reverse_bits_len(query_indices[q], log_height);
        let x = Val::GENERATOR * two_adic_gen.exp_u64(rev_idx as u64);
        let x_ext = Challenge::from(x);

        let mut ro = Challenge::ZERO;
        let mut red_iter = reductions.iter();
        for (batch_idx, claim) in claims.iter().enumerate() {
            let mat_rows = &input_openings[batch_idx].opened_values[q];
            for (mat_idx, mat) in claim.matrices.iter().enumerate() {
                let opened_row = &mat_rows[mat_idx];
                for pt in &mat.points {
                    if opened_row.len() != pt.values.len() {
                        return Err(LedgerError::InvalidStarkProof);
                    }
                    let &(off, sum_at_z) = red_iter
                        .next()
                        .ok_or(LedgerError::InvalidStarkProof)?;
                    let denom = pt.point - x_ext;
                    let denom_inv = denom
                        .try_inverse()
                        .ok_or(LedgerError::InvalidStarkProof)?;
                    let mut sum_at_x = Challenge::ZERO;
                    for (i, &val_x) in opened_row.iter().enumerate() {
                        sum_at_x += alpha_powers[off + i] * Challenge::from(val_x);
                    }
                    ro += (sum_at_z - sum_at_x) * denom_inv;
                }
            }
        }
        out[q] = ro;
    }
    Ok(out)
}

type PreparedP3i3 = (
    InnerStarkProof,
    Vec<
        CommitmentOpening<
            Challenge,
            MerkleCap<Val, [Val; 8]>,
            TwoAdicMultiplicativeCoset<Val>,
        >,
    >,
    [[Val; 8]; MMCS_NUM_TREES],
    Challenge,
    [Challenge; MMCS_NUM_COMMIT_TREES],
    [usize; BATCH_FRI_NUM_QUERIES],
);

/// Decode a `P3I3` proof, pin every structural invariant, and replay the
/// `DuplexChallenger` transcript to derive `(claims, roots, pcs_alpha,
/// fri_betas, query_indices)` inside a panic barrier.
fn prepare_and_replay_p3i3(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<PreparedP3i3, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    validate_statement_shape(statement)?;

    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let proof = decode_inner_proof(inner_proof_bytes)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }

    let random_commit = proof
        .commitments
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?
        .clone();
    let random_vals = proof
        .opened_values
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let trace_next_vals = proof
        .opened_values
        .trace_next
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;

    if random_vals.len() != EXTENSION_DEGREE
        || proof.opened_values.trace_local.len() != WIDTH
        || trace_next_vals.len() != WIDTH
        || proof.opened_values.quotient_chunks.len() != EXPECTED_INNER_QUOTIENT_CHUNKS
        || proof
            .opened_values
            .quotient_chunks
            .iter()
            .any(|c| c.len() != EXTENSION_DEGREE)
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let (rand_openings, fri_proof) = &proof.opening_proof;
    if fri_proof.input_openings.len() != MMCS_NUM_INPUT_TREES
        || fri_proof.commit_phase_commits.len() != MMCS_NUM_COMMIT_TREES
        || fri_proof.commit_phase_openings.len() != MMCS_NUM_COMMIT_TREES
        || fri_proof.commit_pow_witnesses.len() != MMCS_NUM_COMMIT_TREES
        || fri_proof.commit_pow_witnesses.iter().any(|&w| w != Val::ZERO)
        || fri_proof.final_poly.len() != (1 << BATCH_FRI_LOG_FINAL_POLY_LEN)
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    for (round, &log_arity) in EXPECTED_INNER_FRI_LOG_ARITIES.iter().enumerate() {
        let arity = 1usize << log_arity;
        let step = &fri_proof.commit_phase_openings[round];
        if step.sibling_values.len() != BATCH_FRI_NUM_QUERIES
            || step
                .sibling_values
                .iter()
                .any(|s| s.len() != arity - 1)
        {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    let roots: [[Val; 8]; MMCS_NUM_TREES] = [
        extract_single_root(&random_commit)?,
        extract_single_root(&proof.commitments.trace)?,
        extract_single_root(&proof.commitments.quotient_chunks)?,
        extract_single_root(&fri_proof.commit_phase_commits[0])?,
        extract_single_root(&fri_proof.commit_phase_commits[1])?,
        extract_single_root(&fri_proof.commit_phase_commits[2])?,
        extract_single_root(&fri_proof.commit_phase_commits[3])?,
    ];

    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let base_degree_bits = proof.degree_bits - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << proof.degree_bits;

    type InnerPcsT = <InnerConfig as StarkGenericConfig>::Pcs;
    let trace_domain =
        <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, ext_degree);
    let init_trace_domain =
        <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, base_degree);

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
    let randomized_domains: Vec<_> = quotient_domain
        .split_domains(num_quotient_chunks)
        .into_iter()
        .map(|d| {
            <InnerPcsT as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
                pcs,
                d.size() << config.is_zk(),
            )
        })
        .collect();

    // Validate `rand_openings` exact nesting (3 rounds: random, trace, quotient_chunks).
    let rand_at = |round: usize, mat: usize, pt: usize| -> Result<&Vec<Challenge>, LedgerError> {
        let r = rand_openings
            .get(round)
            .and_then(|r| r.get(mat))
            .and_then(|m| m.get(pt))
            .ok_or(LedgerError::InvalidStarkProof)?;
        if r.len() != NUM_RANDOM_CODEWORDS {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(r)
    };
    if rand_openings.len() != MMCS_NUM_INPUT_TREES
        || rand_openings[0].len() != 1
        || rand_openings[0][0].len() != 1
        || rand_openings[1].len() != 1
        || rand_openings[1][0].len() != 2
        || rand_openings[2].len() != EXPECTED_INNER_QUOTIENT_CHUNKS
        || rand_openings[2].iter().any(|m| m.len() != 1)
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let extend = |vals: &[Challenge], rand: &[Challenge]| -> Vec<Challenge> {
        vals.iter().chain(rand.iter()).copied().collect()
    };

    // Replay Stark -> PCS -> FRI DuplexChallenger transcript inside a panic barrier.
    let (alpha, zeta) = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut ch = config.initialise_challenger();
        let mut stark_tx = StarkVerifierTranscript::<InnerChallenger, Val, Challenge>::new(
            &mut ch,
            StarkShape::new::<Val, BatchTransferAir>(
                &air,
                0,
                proof.degree_bits,
                base_degree_bits,
                num_quotient_chunks,
                true,
                config.ood_proof_of_work_bits(),
            ),
        );
        let alpha = stark_tx
            .constraint_phase(proof.commitments.trace.clone(), None, &pi)
            .map_err(|_| LedgerError::InvalidStarkProof)?;
        let zeta = stark_tx
            .ood_phase(
                proof.commitments.quotient_chunks.clone(),
                proof.commitments.random.clone(),
                proof.ood_pow_witness,
            )
            .map_err(|_| LedgerError::InvalidStarkProof)?;
        stark_tx.delegate(|_| ());
        stark_tx.finish();
        Ok::<(Challenge, Challenge), LedgerError>((alpha, zeta))
    })) {
        Ok(Ok(pair)) => pair,
        _ => return Err(LedgerError::InvalidStarkProof),
    };

    let zeta_next = init_trace_domain
        .next_point(zeta)
        .ok_or(LedgerError::InvalidStarkProof)?;

    let mut quotient_mats = Vec::with_capacity(EXPECTED_INNER_QUOTIENT_CHUNKS);
    for (i, dom) in randomized_domains.into_iter().enumerate() {
        quotient_mats.push((
            dom,
            vec![(zeta, extend(&proof.opened_values.quotient_chunks[i], rand_at(2, i, 0)?))],
        ));
    }

    let claims: Vec<
        CommitmentOpening<
            Challenge,
            MerkleCap<Val, [Val; 8]>,
            TwoAdicMultiplicativeCoset<Val>,
        >,
    > = vec![
        (
            random_commit,
            vec![(
                trace_domain,
                vec![(zeta, extend(random_vals, rand_at(0, 0, 0)?))],
            )],
        )
            .into(),
        (
            proof.commitments.trace.clone(),
            vec![(
                trace_domain,
                vec![
                    (zeta, extend(&proof.opened_values.trace_local, rand_at(1, 0, 0)?)),
                    (zeta_next, extend(trace_next_vals, rand_at(1, 0, 1)?)),
                ],
            )],
        )
            .into(),
        (proof.commitments.quotient_chunks.clone(), quotient_mats).into(),
    ];

    let fri_params = inner_fri_params_for_transcript();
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
    if log_global_max_height != EXPECTED_INNER_MERKLE_DEPTH
        || log_arities != EXPECTED_INNER_FRI_LOG_ARITIES
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let (pcs_alpha, betas_vec, indices_vec) =
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut ch = config.initialise_challenger();
            let mut stark_tx = StarkVerifierTranscript::<InnerChallenger, Val, Challenge>::new(
                &mut ch,
                StarkShape::new::<Val, BatchTransferAir>(
                    &air,
                    0,
                    proof.degree_bits,
                    base_degree_bits,
                    num_quotient_chunks,
                    true,
                    config.ood_proof_of_work_bits(),
                ),
            );
            let a2 = stark_tx
                .constraint_phase(proof.commitments.trace.clone(), None, &pi)
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            let z2 = stark_tx
                .ood_phase(
                    proof.commitments.quotient_chunks.clone(),
                    proof.commitments.random.clone(),
                    proof.ood_pow_witness,
                )
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            if a2 != alpha || z2 != zeta {
                return Err(LedgerError::InvalidStarkProof);
            }
            let res = stark_tx.delegate(|challenger| {
                let mut pcs_tx = PcsVerifierTranscript::<InnerChallenger, Val, Challenge>::new(
                    challenger,
                    PcsShape::from_claims(&fri_params, &claims),
                );
                pcs_tx
                    .claimed_openings(&claims)
                    .map_err(|_| LedgerError::InvalidStarkProof)?;
                let pcs_alpha = pcs_tx
                    .batch_phase(Some(fri_proof.batch_pow_witness))
                    .map_err(|_| LedgerError::InvalidStarkProof)?;
                let fri_res = pcs_tx.delegate(|ch_fri| {
                    let mut fri_tx = FriVerifierTranscript::<InnerChallenger, Val, Challenge>::new(
                        ch_fri,
                        FriShape::with_schedule(
                            &fri_params,
                            log_arities.clone(),
                            log_global_max_height,
                        ),
                    );
                    let betas = fri_tx
                        .commit_rounds(
                            &fri_proof.commit_phase_commits,
                            &fri_proof.commit_pow_witnesses,
                        )
                        .map_err(|_| LedgerError::InvalidStarkProof)?;
                    let indices = fri_tx
                        .query_phase(&fri_proof.final_poly, Some(fri_proof.query_pow_witness))
                        .map_err(|_| LedgerError::InvalidStarkProof)?;
                    fri_tx.finish();
                    Ok::<(Vec<Challenge>, Vec<usize>), LedgerError>((betas, indices))
                });
                let (betas, indices) = fri_res?;
                pcs_tx.finish();
                Ok::<(Challenge, Vec<Challenge>, Vec<usize>), LedgerError>((
                    pcs_alpha, betas, indices,
                ))
            });
            stark_tx.finish();
            res
        })) {
            Ok(Ok(triple)) => triple,
            _ => return Err(LedgerError::InvalidStarkProof),
        };

    if betas_vec.len() != MMCS_NUM_COMMIT_TREES || indices_vec.len() != BATCH_FRI_NUM_QUERIES {
        return Err(LedgerError::InvalidStarkProof);
    }
    let fri_betas: [Challenge; MMCS_NUM_COMMIT_TREES] =
        core::array::from_fn(|i| betas_vec[i]);
    let query_indices: [usize; BATCH_FRI_NUM_QUERIES] =
        core::array::from_fn(|i| indices_vec[i]);
    let max_domain = 1usize << EXPECTED_INNER_MERKLE_DEPTH;
    if query_indices.iter().any(|&idx| idx >= max_domain) {
        return Err(LedgerError::InvalidStarkProof);
    }

    Ok((proof, claims, roots, pcs_alpha, fri_betas, query_indices))
}

fn verify_mmcs_core(
    proof: &InnerStarkProof,
    claims: &[CommitmentOpening<
        Challenge,
        MerkleCap<Val, [Val; 8]>,
        TwoAdicMultiplicativeCoset<Val>,
    >],
    query_indices: &[usize; BATCH_FRI_NUM_QUERIES],
    roots: &[[Val; 8]; MMCS_NUM_TREES],
    pcs_alpha: Challenge,
    fri_betas: &[Challenge; MMCS_NUM_COMMIT_TREES],
) -> Result<P3i3MmcsVerification, LedgerError> {
    let max_domain = 1usize << EXPECTED_INNER_MERKLE_DEPTH;
    if query_indices.iter().any(|&idx| idx >= max_domain) {
        return Err(LedgerError::InvalidStarkProof);
    }

    let (_, fri_proof) = &proof.opening_proof;
    let mut openings: Vec<MmcsOpeningWitness> = Vec::with_capacity(MMCS_TOTAL_OPENINGS);

    // 1. Verify all 3 depth-15 input trees (`random`, `trace`, `quotient_chunks`).
    let quotient_widths = [QUOTIENT_MAT_WIDTH; EXPECTED_INNER_QUOTIENT_CHUNKS];
    let input_widths: [&[usize]; MMCS_NUM_INPUT_TREES] = [
        &[RANDOM_MAT_WIDTH],
        &[TRACE_MAT_WIDTH],
        &quotient_widths,
    ];
    for tree_idx in 0..MMCS_NUM_INPUT_TREES {
        let batch = &fri_proof.input_openings[tree_idx];
        let preimages = build_input_batch_preimages(batch, input_widths[tree_idx])?;
        let tree_openings = verify_and_expand_pruned_tree(
            tree_idx,
            query_indices,
            preimages,
            &batch.opening_proof.1.sibling_hashes,
            roots[tree_idx],
        )?;
        openings.extend(tree_openings);
    }

    // 2. Derive the 26 initial FRI reduced openings from the authenticated input rows.
    let mut cur_folded =
        compute_reduced_openings(claims, &fri_proof.input_openings, query_indices, pcs_alpha)?;
    let mut cur_domain_idx = *query_indices;
    let mut log_current = EXPECTED_INNER_MERKLE_DEPTH;

    // 3. Reconstruct commit-phase leaf rows via FRI folding and verify all 4 commit-phase trees
    //    (depths 12 / 9 / 6 / 5).
    for (round, &log_arity) in EXPECTED_INNER_FRI_LOG_ARITIES.iter().enumerate() {
        let tree_idx = MMCS_NUM_INPUT_TREES + round;
        let arity = 1usize << log_arity;
        let step = &fri_proof.commit_phase_openings[round];
        let (salts, pruned) = &step.opening_proof;
        if salts.len() != BATCH_FRI_NUM_QUERIES || step.sibling_values.len() != BATCH_FRI_NUM_QUERIES
        {
            return Err(LedgerError::InvalidStarkProof);
        }

        let log_folded = log_current - log_arity;
        let shift = MMCS_TREE_INDEX_SHIFTS[tree_idx];
        let mut tree_indices = [0usize; BATCH_FRI_NUM_QUERIES];
        let mut preimages = Vec::with_capacity(BATCH_FRI_NUM_QUERIES);
        let beta = fri_betas[round];

        for q in 0..BATCH_FRI_NUM_QUERIES {
            let salt_rows = &salts[q];
            let sib_vals = &step.sibling_values[q];
            if salt_rows.len() != 1
                || salt_rows[0].len() != MMCS_HIDING_SALT_LEN
                || sib_vals.len() != arity - 1
            {
                return Err(LedgerError::InvalidStarkProof);
            }

            let dom_idx = cur_domain_idx[q];
            let pos = dom_idx % arity;
            let mut evals = vec![Challenge::ZERO; arity];
            evals[pos] = cur_folded[q];
            let mut sib_iter = sib_vals.iter();
            for (slot, slot_val) in evals.iter_mut().enumerate() {
                if slot != pos {
                    *slot_val = *sib_iter.next().ok_or(LedgerError::InvalidStarkProof)?;
                }
            }

            let parent_idx = dom_idx >> log_arity;
            if parent_idx != (query_indices[q] >> shift) {
                return Err(LedgerError::InvalidStarkProof);
            }
            tree_indices[q] = parent_idx;

            // Flatten `EF5` row via `ExtensionMmcs` layout, then append the 4 hiding salts.
            let mut pre = Vec::with_capacity(arity * EXTENSION_DEGREE + MMCS_HIDING_SALT_LEN);
            for ev in &evals {
                pre.extend_from_slice(
                    <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(ev),
                );
            }
            pre.extend_from_slice(&salt_rows[0]);
            preimages.push(pre);

            // Advance `cur_folded[q]` via the exact in-circuit binary-tree FRI fold formula.
            let subgroup_start = Val::two_adic_generator(log_folded + log_arity)
                .exp_u64(reverse_bits_len(parent_idx, log_folded) as u64);
            let points = reversed_points(subgroup_start, log_arity, arity);
            cur_folded[q] =
                tree_fold_native(&evals, &beta, &points).ok_or(LedgerError::InvalidStarkProof)?;
            cur_domain_idx[q] = parent_idx;
        }

        let tree_openings = verify_and_expand_pruned_tree(
            tree_idx,
            &tree_indices,
            preimages,
            &pruned.sibling_hashes,
            roots[tree_idx],
        )?;
        openings.extend(tree_openings);
        log_current = log_folded;
    }

    // 4. Confirm the final folded value agrees with `final_poly` at every query index.
    let log_final_height = BATCH_FRI_LOG_BLOWUP + BATCH_FRI_LOG_FINAL_POLY_LEN;
    if log_current != log_final_height {
        return Err(LedgerError::InvalidStarkProof);
    }
    for q in 0..BATCH_FRI_NUM_QUERIES {
        let x = Val::two_adic_generator(log_final_height)
            .exp_u64(reverse_bits_len(cur_domain_idx[q], log_final_height) as u64);
        let x_ext = basis_to_challenge([x, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO]);
        let mut final_eval = Challenge::ZERO;
        for &c in fri_proof.final_poly.iter().rev() {
            final_eval = final_eval * x_ext + c;
        }
        if final_eval != cur_folded[q] {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    Ok(P3i3MmcsVerification {
        query_indices: *query_indices,
        roots: *roots,
        openings,
    })
}

/// Replay the `P3I3` transcript and independently verify all `26 × 7 = 182`
/// MMCS leaf-hash and positional Merkle path openings against the proof's
/// squeezed `query_indices[0..26]` and 7 Merkle roots.
pub fn verify_all_p3i3_mmcs_openings(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<P3i3MmcsVerification, LedgerError> {
    let (proof, claims, roots, pcs_alpha, fri_betas, query_indices) =
        prepare_and_replay_p3i3(network, statement, inner_proof_bytes)?;
    verify_mmcs_core(&proof, &claims, &query_indices, &roots, pcs_alpha, &fri_betas)
}

/// Verify all `26 × 7 = 182` MMCS openings against caller-specified
/// `expected_query_indices` and `expected_roots` (useful for cross-binding
/// against `DuplexSpongeAir` output and negative query-index/root tests).
pub fn verify_p3i3_mmcs_with_query_indices(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
    expected_query_indices: &[usize; BATCH_FRI_NUM_QUERIES],
    expected_roots: &[[Val; 8]; MMCS_NUM_TREES],
) -> Result<P3i3MmcsVerification, LedgerError> {
    let (proof, claims, _roots, pcs_alpha, fri_betas, _q) =
        prepare_and_replay_p3i3(network, statement, inner_proof_bytes)?;
    verify_mmcs_core(
        &proof,
        &claims,
        expected_query_indices,
        expected_roots,
        pcs_alpha,
        &fri_betas,
    )
}

/// Build the structured `5`-row-per-`Poseidon2BabyBear<24>` witness trace
/// for all `26 × 7 = 182` verified MMCS openings, ready to embed into
/// `InnerVerifierAir`.
///
/// Fails closed: re-verifies every leaf hash, positional direction bit, and
/// Merkle path via [`verify_mmcs_verification_witness`] before emitting any
/// trace rows.
pub fn build_mmcs_verification_trace(
    verification: &P3i3MmcsVerification,
) -> Result<MmcsVerificationTrace, LedgerError> {
    verify_mmcs_verification_witness(verification)?;

    let mut total_leaf_hash_perms = 0usize;
    let mut total_merkle_perms = 0usize;
    for op in &verification.openings {
        total_leaf_hash_perms += op.leaf_preimage.len().div_ceil(SPONGE_RATE);
        total_merkle_perms += op.depth;
    }
    let total_perms = total_leaf_hash_perms + total_merkle_perms;
    let total_rows = total_perms
        .checked_mul(5)
        .ok_or(LedgerError::InvalidStarkProof)?;

    let mut steps = Vec::with_capacity(total_perms);
    let mut values = vec![Val::ZERO; total_rows * MMCS_TRACE_WIDTH];
    let mut row_cursor = 0usize;

    for op in &verification.openings {
        // Phase A: `PaddingFreeSponge<Poseidon2BabyBear<24>, 24, 16, 8>` leaf hash blocks.
        let num_blocks = op.leaf_preimage.len().div_ceil(SPONGE_RATE);
        let mut sponge_state: Poseidon2State = [Val::ZERO; W];
        for blk_idx in 0..num_blocks {
            let start = blk_idx * SPONGE_RATE;
            let end = (start + SPONGE_RATE).min(op.leaf_preimage.len());
            let num_absorbed = end - start;
            let prev_state = sponge_state;
            let mut rate_input = [Val::ZERO; SPONGE_RATE];
            rate_input[..num_absorbed].copy_from_slice(&op.leaf_preimage[start..end]);

            // Overwrite mode: `in_state[0..num_absorbed] = rate_input[0..num_absorbed]`,
            // while `in_state[num_absorbed..24]` preserves `prev_state[num_absorbed..24]`.
            let mut in_state = prev_state;
            in_state[..num_absorbed].copy_from_slice(&rate_input[..num_absorbed]);

            let (perm_rows, out_state) = generate_perm_rows(&in_state);
            let is_first = blk_idx == 0;
            let is_last = blk_idx + 1 == num_blocks;
            if is_last && out_state[..8] != op.leaf_hash[..] {
                return Err(LedgerError::InvalidStarkProof);
            }

            for ph in 0..5 {
                let off = (row_cursor + ph) * MMCS_TRACE_WIDTH;
                values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            }
            let r0 = row_cursor * MMCS_TRACE_WIDTH;
            values[r0 + MM_MODE] = Val::new(MMCS_MODE_LEAF_HASH);
            values[r0 + MM_TREE] = Val::new(op.tree_idx as u32);
            values[r0 + MM_QUERY] = Val::new(op.query_idx as u32);
            values[r0 + MM_STEP] = Val::new(blk_idx as u32);
            values[r0 + MM_IS_FIRST] = Val::new(u32::from(is_first));
            values[r0 + MM_IS_LAST] = Val::new(u32::from(is_last));
            values[r0 + MM_IS_RIGHT] = Val::ZERO;
            values[r0 + MM_NUM_ABS] = Val::new(num_absorbed as u32);
            values[r0 + MM_LEAF_INDEX] = Val::new(op.leaf_index);
            values[r0 + MM_PREV_OR_CUR..r0 + MM_PREV_OR_CUR + W].copy_from_slice(&prev_state);
            values[r0 + MM_RATE..r0 + MM_RATE + SPONGE_RATE].copy_from_slice(&rate_input);

            steps.push(MmcsTraceStep {
                kind: MmcsStepKind::LeafHash,
                tree_idx: op.tree_idx as u8,
                query_idx: op.query_idx as u8,
                step_idx: blk_idx as u8,
                is_first,
                is_last,
                is_right: false,
                num_absorbed: num_absorbed as u8,
                leaf_index: op.leaf_index,
                prev_state,
                rate_input,
                cur_digest: [Val::ZERO; 8],
                sib_digest: [Val::ZERO; 8],
                out_state,
                perm_rows,
            });
            sponge_state = out_state;
            row_cursor += 5;
        }

        // Phase B: `TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24>` Merkle path steps.
        let mut cur_digest = op.leaf_hash;
        for (lvl, &(sib_digest, is_right)) in op.steps.iter().enumerate() {
            let mut in_state: Poseidon2State = [Val::ZERO; W];
            if is_right {
                in_state[0..8].copy_from_slice(&sib_digest);
                in_state[8..16].copy_from_slice(&cur_digest);
            } else {
                in_state[0..8].copy_from_slice(&cur_digest);
                in_state[8..16].copy_from_slice(&sib_digest);
            }
            let (perm_rows, out_state) = generate_perm_rows(&in_state);
            let is_first = lvl == 0;
            let is_last = lvl + 1 == op.depth;
            if is_last && out_state[..8] != op.root[..] {
                return Err(LedgerError::InvalidStarkProof);
            }

            for ph in 0..5 {
                let off = (row_cursor + ph) * MMCS_TRACE_WIDTH;
                values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            }
            let r0 = row_cursor * MMCS_TRACE_WIDTH;
            values[r0 + MM_MODE] = Val::new(MMCS_MODE_MERKLE);
            values[r0 + MM_TREE] = Val::new(op.tree_idx as u32);
            values[r0 + MM_QUERY] = Val::new(op.query_idx as u32);
            values[r0 + MM_STEP] = Val::new(lvl as u32);
            values[r0 + MM_IS_FIRST] = Val::new(u32::from(is_first));
            values[r0 + MM_IS_LAST] = Val::new(u32::from(is_last));
            values[r0 + MM_IS_RIGHT] = Val::new(u32::from(is_right));
            values[r0 + MM_NUM_ABS] = Val::ZERO;
            values[r0 + MM_LEAF_INDEX] = Val::new(op.leaf_index);
            values[r0 + MM_PREV_OR_CUR..r0 + MM_PREV_OR_CUR + 8].copy_from_slice(&cur_digest);
            values[r0 + MM_PREV_OR_CUR + 8..r0 + MM_PREV_OR_CUR + 16].copy_from_slice(&sib_digest);

            steps.push(MmcsTraceStep {
                kind: MmcsStepKind::MerkleCompress,
                tree_idx: op.tree_idx as u8,
                query_idx: op.query_idx as u8,
                step_idx: lvl as u8,
                is_first,
                is_last,
                is_right,
                num_absorbed: 0,
                leaf_index: op.leaf_index,
                prev_state: [Val::ZERO; W],
                rate_input: [Val::ZERO; SPONGE_RATE],
                cur_digest,
                sib_digest,
                out_state,
                perm_rows,
            });
            cur_digest = core::array::from_fn(|i| out_state[i]);
            row_cursor += 5;
        }
    }

    debug_assert_eq!(row_cursor, total_rows);
    Ok(MmcsVerificationTrace {
        total_leaf_hash_perms,
        total_merkle_perms,
        steps,
        matrix: RowMajorMatrix::new(values, MMCS_TRACE_WIDTH),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inner_codec::encode_inner_proof;
    use crate::inner_config::InnerFieldHash;
    use crate::inner_stark::prove_inner_private_transfer;
    use crate::poseidon2::empty_root;
    use crate::witness::{keypair_from_seed, InputNoteWitness, OutputNoteWitness, TransferWitness};
    use mastercoin_ledger_core::{AccountId, PrivateDeltaMode, BABY_BEAR_P};
    use crate::digest::StarkDigest;
    use p3_baby_bear::default_babybear_poseidon2_24;
    use p3_matrix::Matrix;
    use p3_symmetric::CryptographicHasher;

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

    fn sample_p3i3_proof(net: LedgerNetwork, seed: u8, amount: u64) -> (PrivateTransferStatement, Vec<u8>) {
        let root = empty_root(net).to_bytes();
        let (_sk, pk) = keypair_from_seed(net, &[seed; 32]);
        let mut acct: AccountId = [0x02u8; 33];
        acct[1] = seed;
        let wit = TransferWitness {
            inputs: [
                InputNoteWitness::dummy(
                    digest_seed(seed as u32 * 10 + 1),
                    digest_seed(seed as u32 * 10 + 2),
                ),
                InputNoteWitness::dummy(
                    digest_seed(seed as u32 * 10 + 3),
                    digest_seed(seed as u32 * 10 + 4),
                ),
            ],
            outputs: [
                OutputNoteWitness {
                    amount,
                    pk_hash: pk,
                    salt: digest_seed(seed as u32 * 10 + 5),
                },
                OutputNoteWitness {
                    amount: 0,
                    pk_hash: pk,
                    salt: digest_seed(seed as u32 * 10 + 6),
                },
            ],
        };
        prove_inner_private_transfer(
            net,
            1,
            PrivateDeltaMode::Shield,
            amount,
            Some(acct),
            root,
            &wit,
        )
        .expect("real P3I3 proof generation must succeed")
    }

    #[test]
    fn verifier_mmcs_padding_free_sponge_matches_plonky3_exact_overwrite_mode() {
        let hasher = InnerFieldHash::new(default_babybear_poseidon2_24());
        // Include partial blocks (1, 14, 15, 17, 44, 157) and exact multiples (16, 32, 112).
        for len in [1usize, 14, 15, 16, 17, 32, 44, 112, 157] {
            let input: Vec<Val> = (0..len).map(|i| Val::new((i as u32 * 37 + 13) % BABY_BEAR_P)).collect();
            let got = padding_free_sponge_hash(&input);
            let want = hasher.hash_iter(input.iter().copied());
            assert_eq!(got, want, "PaddingFreeSponge mismatch at length {len}");
        }
    }

    #[test]
    fn verifier_mmcs_positive_full_26x7_openings_and_trace_builder() {
        let net = LedgerNetwork::Signet;
        let (stmt, proof_bytes) = sample_p3i3_proof(net, 0x51, 42_000);

        let verified = verify_all_p3i3_mmcs_openings(net, &stmt, &proof_bytes)
            .expect("all 26 x 7 = 182 MMCS openings must verify on a real P3I3 proof");
        assert_eq!(verified.openings.len(), MMCS_TOTAL_OPENINGS);
        assert_eq!(verified.openings.len(), 182);

        // Verify exact tree depths, preimage lengths, and shifted leaf indices across all 182 openings.
        for tree_idx in 0..MMCS_NUM_TREES {
            for q in 0..BATCH_FRI_NUM_QUERIES {
                let op = verified.opening(tree_idx, q).expect("opening must exist");
                assert_eq!(op.depth, MMCS_TREE_DEPTHS[tree_idx]);
                assert_eq!(op.steps.len(), MMCS_TREE_DEPTHS[tree_idx]);
                assert_eq!(op.leaf_preimage.len(), MMCS_LEAF_PREIMAGE_LENS[tree_idx]);
                assert_eq!(
                    op.leaf_index,
                    (verified.query_indices[q] >> MMCS_TREE_INDEX_SHIFTS[tree_idx]) as u32
                );
                assert_eq!(op.root, verified.roots[tree_idx]);
            }
        }

        // Cross-check Mainnet gate fails closed.
        assert_eq!(
            verify_all_p3i3_mmcs_openings(LedgerNetwork::Mainnet, &stmt, &proof_bytes),
            Err(LedgerError::InvalidStarkProof)
        );

        // Build witness trace and check exact permutation/row counts and step chaining.
        let trace = build_mmcs_verification_trace(&verified)
            .expect("building MMCS verification trace from verified openings must succeed");
        assert_eq!(trace.total_leaf_hash_perms, 26 * (1 + 10 + 7 + 3 + 3 + 3 + 1)); // 728
        assert_eq!(trace.total_merkle_perms, 26 * (15 + 15 + 15 + 12 + 9 + 6 + 5)); // 2002
        assert_eq!(trace.steps.len(), 2_730);
        assert_eq!(trace.matrix.width(), MMCS_TRACE_WIDTH);
        assert_eq!(trace.matrix.height(), 2_730 * 5);

        // Verify algebraic chaining across every single emitted 5-row step.
        let mut idx = 0usize;
        for op in &verified.openings {
            let num_blocks = op.leaf_preimage.len().div_ceil(SPONGE_RATE);
            let mut prev = [Val::ZERO; W];
            for blk in 0..num_blocks {
                let s = &trace.steps[idx];
                assert_eq!(s.kind, MmcsStepKind::LeafHash);
                assert_eq!(s.prev_state, prev);
                assert_eq!(s.is_first, blk == 0);
                assert_eq!(s.is_last, blk + 1 == num_blocks);
                let mut st = prev;
                let k = usize::from(s.num_absorbed);
                st[..k].copy_from_slice(&s.rate_input[..k]);
                assert_eq!(permute(&st), s.out_state);
                let r0 = idx * 5 * MMCS_TRACE_WIDTH;
                assert_eq!(trace.matrix.values[r0 + MM_MODE], Val::new(MMCS_MODE_LEAF_HASH));
                assert_eq!(trace.matrix.values[r0 + MM_NUM_ABS], Val::new(k as u32));
                prev = s.out_state;
                idx += 1;
            }
            let mut cur: [Val; 8] = core::array::from_fn(|i| prev[i]);
            assert_eq!(cur, op.leaf_hash);
            for lvl in 0..op.depth {
                let s = &trace.steps[idx];
                assert_eq!(s.kind, MmcsStepKind::MerkleCompress);
                assert_eq!(s.cur_digest, cur);
                assert_eq!(s.sib_digest, op.steps[lvl].0);
                assert_eq!(s.is_right, op.steps[lvl].1);
                assert_eq!(s.is_first, lvl == 0);
                assert_eq!(s.is_last, lvl + 1 == op.depth);
                let expected_out = if s.is_right {
                    truncated_poseidon2_compress(&s.sib_digest, &cur)
                } else {
                    truncated_poseidon2_compress(&cur, &s.sib_digest)
                };
                assert_eq!(&s.out_state[..8], &expected_out[..]);
                let r0 = idx * 5 * MMCS_TRACE_WIDTH;
                assert_eq!(trace.matrix.values[r0 + MM_MODE], Val::new(MMCS_MODE_MERKLE));
                assert_eq!(
                    trace.matrix.values[r0 + MM_IS_RIGHT],
                    Val::new(u32::from(s.is_right))
                );
                cur = expected_out;
                idx += 1;
            }
            assert_eq!(cur, op.root);
        }
        assert_eq!(idx, trace.steps.len());

        // Cross-check caller-supplied query_indices & roots verification succeeds on untouched values.
        let rechecked = verify_p3i3_mmcs_with_query_indices(
            net,
            &stmt,
            &proof_bytes,
            &verified.query_indices,
            &verified.roots,
        )
        .expect("exact query indices and roots must verify");
        assert_eq!(rechecked, verified);
    }

    #[test]
    fn verifier_mmcs_negative_tamper_leaf_sibling_and_query_index() {
        let net = LedgerNetwork::Signet;
        let (stmt, proof_bytes) = sample_p3i3_proof(net, 0x52, 88_000);
        let verified = verify_all_p3i3_mmcs_openings(net, &stmt, &proof_bytes)
            .expect("baseline real P3I3 proof must verify");

        // (a) Flip a single leaf element across every tree (witness level + trace builder + raw proof).
        for tree_idx in 0..MMCS_NUM_TREES {
            let mut bad = verified.clone();
            let pos = tree_idx * BATCH_FRI_NUM_QUERIES + (tree_idx % BATCH_FRI_NUM_QUERIES);
            bad.openings[pos].leaf_preimage[0] += Val::ONE;
            assert_eq!(
                verify_mmcs_verification_witness(&bad),
                Err(LedgerError::InvalidStarkProof),
                "leaf preimage tamper on tree {tree_idx} must reject"
            );
            assert_eq!(
                build_mmcs_verification_trace(&bad),
                Err(LedgerError::InvalidStarkProof),
                "trace builder must reject leaf tamper on tree {tree_idx}"
            );
            // Also tamper cached leaf_hash directly.
            let mut bad_h = verified.clone();
            bad_h.openings[pos].leaf_hash[0] += Val::ONE;
            assert_eq!(
                verify_mmcs_verification_witness(&bad_h),
                Err(LedgerError::InvalidStarkProof),
                "leaf hash tamper on tree {tree_idx} must reject"
            );
        }
        // Raw proof: flip one trace input leaf element.
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.input_openings[1].opened_values[0][0][0] += Val::ONE;
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "raw P3I3 trace leaf element flip must reject"
            );
        }
        // Raw proof: flip one input hiding salt element.
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.input_openings[0].opening_proof.0[0][0][0] += Val::ONE;
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "raw P3I3 input salt flip must reject"
            );
        }
        // Raw proof: flip one FRI commit-phase sibling leaf value.
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.commit_phase_openings[1].sibling_values[0][0] += Challenge::ONE;
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "raw P3I3 commit-phase leaf element flip must reject"
            );
        }
        // Raw proof: flip one FRI commit-phase hiding salt element.
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.commit_phase_openings[2].opening_proof.0[0][0][0] += Val::ONE;
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "raw P3I3 commit-phase salt flip must reject"
            );
        }

        // (b) Flip a sibling hash at depth d across every tree (leaf, mid, and top levels + raw proof).
        for tree_idx in 0..MMCS_NUM_TREES {
            let depth = MMCS_TREE_DEPTHS[tree_idx];
            for d in [0usize, depth / 2, depth - 1] {
                let mut bad = verified.clone();
                let pos = tree_idx * BATCH_FRI_NUM_QUERIES + (d % BATCH_FRI_NUM_QUERIES);
                bad.openings[pos].steps[d].0[0] += Val::ONE;
                assert_eq!(
                    verify_mmcs_verification_witness(&bad),
                    Err(LedgerError::InvalidStarkProof),
                    "sibling hash tamper on tree {tree_idx} depth {d} must reject"
                );
                assert_eq!(
                    build_mmcs_verification_trace(&bad),
                    Err(LedgerError::InvalidStarkProof),
                    "trace builder must reject sibling tamper on tree {tree_idx} depth {d}"
                );
            }
        }
        // Raw proof: flip one pruned sibling hash in an input tree and in a commit-phase tree.
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.input_openings[2].opening_proof.1.sibling_hashes[0][0] += Val::ONE;
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "raw P3I3 input pruned sibling hash flip must reject"
            );
        }
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.commit_phase_openings[0].opening_proof.1.sibling_hashes[0][0] +=
                Val::ONE;
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "raw P3I3 commit-phase pruned sibling hash flip must reject"
            );
        }
        // Raw proof: extra trailing pruned sibling hash must reject.
        {
            let mut raw = decode_inner_proof(&proof_bytes).unwrap();
            raw.opening_proof.1.input_openings[0]
                .opening_proof
                .1
                .sibling_hashes
                .push([Val::ZERO; 8]);
            let tampered = encode_inner_proof(&raw).unwrap();
            assert_eq!(
                verify_all_p3i3_mmcs_openings(net, &stmt, &tampered),
                Err(LedgerError::InvalidStarkProof),
                "extra trailing pruned sibling hash must reject"
            );
        }

        // (c) Flip a query index bit (witness, path direction bit, and raw-proof verifier input).
        for bit in [0usize, 3, 6, 9, 10, 14] {
            let mut bad_q = verified.query_indices;
            bad_q[0] ^= 1usize << bit;
            assert_eq!(
                verify_p3i3_mmcs_with_query_indices(
                    net,
                    &stmt,
                    &proof_bytes,
                    &bad_q,
                    &verified.roots,
                ),
                Err(LedgerError::InvalidStarkProof),
                "flipped query index bit {bit} must reject against real P3I3 proof"
            );

            let mut bad_w = verified.clone();
            bad_w.query_indices[0] ^= 1usize << bit;
            assert_eq!(
                verify_mmcs_verification_witness(&bad_w),
                Err(LedgerError::InvalidStarkProof),
                "witness verifier must reject flipped query index bit {bit}"
            );
            assert_eq!(
                build_mmcs_verification_trace(&bad_w),
                Err(LedgerError::InvalidStarkProof),
                "trace builder must reject flipped query index bit {bit}"
            );
        }
        // Flip a Merkle path direction bit `is_right` at level d.
        for tree_idx in 0..MMCS_NUM_TREES {
            let mut bad_dir = verified.clone();
            let pos = tree_idx * BATCH_FRI_NUM_QUERIES;
            let d = MMCS_TREE_DEPTHS[tree_idx] - 1;
            bad_dir.openings[pos].steps[d].1 = !bad_dir.openings[pos].steps[d].1;
            assert_eq!(
                verify_mmcs_verification_witness(&bad_dir),
                Err(LedgerError::InvalidStarkProof),
                "flipped direction bit on tree {tree_idx} depth {d} must reject"
            );
        }
        // Flip a single root digest lane.
        for tree_idx in 0..MMCS_NUM_TREES {
            let mut bad_roots = verified.roots;
            bad_roots[tree_idx][0] += Val::ONE;
            assert_eq!(
                verify_p3i3_mmcs_with_query_indices(
                    net,
                    &stmt,
                    &proof_bytes,
                    &verified.query_indices,
                    &bad_roots,
                ),
                Err(LedgerError::InvalidStarkProof),
                "flipped root on tree {tree_idx} must reject"
            );
        }
    }

    #[test]
    fn verifier_mmcs_rejects_inconsistent_duplicate_query_preimages() {
        let root = [Val::ZERO; 8];
        let mut indices = [0usize; BATCH_FRI_NUM_QUERIES];
        indices[0] = 7;
        indices[1] = 7;
        for (i, slot) in indices.iter_mut().enumerate().skip(2) {
            *slot = i + 10;
        }
        let mut preimages: Vec<Vec<Val>> = (0..BATCH_FRI_NUM_QUERIES)
            .map(|_| vec![Val::ONE; MMCS_LEAF_PREIMAGE_LENS[6]])
            .collect();
        preimages[1][0] = Val::TWO; // disagree with duplicate query slot 0
        assert_eq!(
            verify_and_expand_pruned_tree(6, &indices, preimages, &[], root),
            Err(LedgerError::InvalidStarkProof)
        );
    }
}
