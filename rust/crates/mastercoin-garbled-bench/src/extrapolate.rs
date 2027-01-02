//! Extrapolation from measured per-gadget gate counts to full
//! garbled-verifier instances, cut-and-choose multipliers, and on-chain
//! dispute vBytes. Every structural count is a named constant with its
//! source stated, so the arithmetic can be audited and re-run.

pub const GIB: f64 = 1_073_741_824.0;
pub const MIB: f64 = 1_048_576.0;

// ---------- mastercoin-stark v1 outer verifier structure ----------
// Sources: rust/crates/mastercoin-stark/src/{air.rs,config.rs,params.rs}:
// BabyBear + BinomialExtensionField<_,5>, SHA-256 FRI (ByteHash=Sha256,
// CompressionFunctionFromHasher<Sha256,2,32>, SerializingHasher leaves),
// FRI_LOG_BLOWUP=4, FRI_NUM_QUERIES=34, FRI_MAX_LOG_ARITY=3,
// FRI_LOG_FINAL_POLY_LEN=0, TRACE_HEIGHT=128, EXPECTED_PROOF_DEGREE_BITS=8,
// TransferAir: 2276 constraints, 1556 batched openings (params.rs comment),
// proof size cap 262144 (256 KiB). Trace width is pinned, not a free
// parameter: air.rs `pub const WIDTH: usize = C_RBITS + 16` = 450
// Poseidon2 columns (Poseidon2Cols<_,24,7,1,4,21>) + 158 side columns
// = 608. PUBLIC_INPUTS_LEN = 69 (params.rs). The PCS/MMCS are hiding
// variants (HidingFriPcs with NUM_RANDOM_CODEWORDS = 5 random codewords;
// MerkleTreeHidingMmcs<..., 2, 32, 4> with 4-limb leaf salts), whose
// openings/salts a purely structural count easily under-prices — so
// proof/input size below uses the proof length measured by the
// mastercoin-stark test `valid_proof_verifies_and_fits_cap` on this
// checkout, with the structural count kept as a labelled lower bound.
pub const MS_DEGREE_BITS: usize = 8;
pub const MS_LOG_BLOWUP: usize = 4;
pub const MS_QUERIES: usize = 34;
pub const MS_LOG_ARITY: usize = 3;
pub const MS_CONSTRAINTS: usize = 2276;
pub const MS_BATCHED_OPENINGS: usize = 1556;
/// Pinned opened trace-row width in BabyBear elements
/// (`mastercoin-stark/src/air.rs`: `WIDTH = C_RBITS + 16` = 608).
pub const MS_TRACE_WIDTH: usize = 608;
/// Public inputs per v1 proof (`mastercoin-stark/src/params.rs`:
/// `PUBLIC_INPUTS_LEN`), each one 32-bit BabyBear word on the wire.
pub const MS_PUBLIC_INPUTS: usize = 69;
/// Serialized v1 TransferAir proof length on this checkout
/// (`valid_proof_verifies_and_fits_cap`, mastercoin-stark attack
/// suite). The length varies run to run — 236,489..=240,265 B over
/// five runs — so the largest measured sample is used, keeping
/// input/on-chain accounting from undercounting.
pub const MS_PROOF_BYTES_MEASURED: usize = 240_265;
/// Garbled-circuit input bits for a real v1 proof: proof bits plus
/// public-input bits.
pub const MS_INPUT_BITS_MEASURED: usize = MS_PROOF_BYTES_MEASURED * 8 + MS_PUBLIC_INPUTS * 32;
/// Average ext-field muls per AIR constraint at OOD evaluation.
pub const MS_EXT_MULS_PER_CONSTRAINT: usize = 2;
/// Ext muls per FRI fold of an arity-8 point set (fold polynomial eval).
pub const MS_EXT_MULS_PER_FOLD: usize = 16;

fn ceil_div(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}
/// SHA-256 compressions to hash `len` bytes (FIPS padding: +1 +8 bytes).
pub fn sha256_compressions_for_len(len: usize) -> usize {
    ceil_div(len + 9, 64)
}

#[derive(Debug, Clone)]
pub struct MsModel {
    pub trace_width: usize,
    // hash accounting
    pub lde_log: usize,
    pub node_hashes_per_query: usize,
    pub leaf_hash_compressions_per_query: usize,
    pub total_compressions: usize,
    // field accounting
    pub ext_muls: usize,
    pub ext_adds: usize,
    // proof / input accounting
    /// Structural lower bound from the openings counted below.
    pub proof_bytes_structural: usize,
    /// Headline proof size: the measured serialized v1 proof.
    pub proof_bytes: usize,
    pub input_bits: usize,
}

pub fn mastercoin_stark_model(trace_width: usize) -> MsModel {
    // LDE domain 2^(8+4) = 4096, Merkle depth 12.
    let lde_log = MS_DEGREE_BITS + MS_LOG_BLOWUP;
    let depth = lde_log;
    // FRI layers after arity-8 folds: 4096 -> 512 -> 64 -> 8 -> 1(final poly len 1)
    let fri_depths = [lde_log - MS_LOG_ARITY, lde_log - 2 * MS_LOG_ARITY, lde_log - 3 * MS_LOG_ARITY]; // 9,6,3
    // Per query Merkle *node* hashes (each = SHA256(64B) = 2-block circuit):
    // trace path + quotient path + 3 FRI layer paths.
    let node_hashes_per_query = depth + depth + fri_depths.iter().sum::<usize>();
    // Per query *leaf* hashes, counted in compressions:
    // trace leaf = row of trace_width BabyBear (4 B each), quotient leaf =
    // 32 quotient chunks x ext5 (32*5*4 B), each FRI layer leaf = one folded
    // arity-8 set of ext5 values opened as siblings (8*5*4 B) per layer tree.
    let leaf_comp_per_query = sha256_compressions_for_len(trace_width * 4)
        + sha256_compressions_for_len(32 * 5 * 4)
        + fri_depths.len() * sha256_compressions_for_len(8 * 5 * 4);
    // One-time hashes: challenger absorbs of commitments/OOD values and
    // PoW grinding checks are small next to per-query work; count 256
    // compressions flat so they are not silently zero.
    let total_compressions = MS_QUERIES * (node_hashes_per_query * 2 + leaf_comp_per_query) + 256;
    // Field work:
    // - AIR constraint evaluation at OOD points: MS_CONSTRAINTS * avg muls.
    // - RLC of batched openings into the first FRI layer: MS_BATCHED_OPENINGS.
    // - FRI folds: queries * layers * muls-per-fold.
    // - quotient/OOD point arithmetic allowance: 1000 ext muls flat.
    let ext_muls = MS_CONSTRAINTS * MS_EXT_MULS_PER_CONSTRAINT
        + MS_BATCHED_OPENINGS
        + MS_QUERIES * fri_depths.len() * MS_EXT_MULS_PER_FOLD
        + 1000;
    let ext_adds = ext_muls; // same order; adds are ~25x cheaper per ext op, kept for completeness
    // Proof bytes modelled from the same openings (structural lower
    // bound): per query: paths (node hashes * 32B) + leaves (trace row
    // + quotient values + 3 FRI sibling sets); one-time: commitments
    // (4*32B), trace OOD rows as extension elements (trace_local /
    // trace_next are Challenge = BinomialExtensionField<_,5>, 20 B per
    // column — see mastercoin-stark proof_inspect.rs), final poly
    // (5*4B), PoW nonces. This bound omits hiding-PCS random-codeword
    // openings and MMCS leaf salts, so the headline proof/input sizes
    // are the measured serialized proof (MS_PROOF_BYTES_MEASURED),
    // never the smaller structural number.
    let per_query_bytes = node_hashes_per_query * 32
        + trace_width * 4
        + 32 * 5 * 4
        + fri_depths.len() * 8 * 5 * 4;
    let proof_bytes_structural = MS_QUERIES * per_query_bytes + 4 * 32 + 2 * trace_width * 20 + 20 + 64;
    let proof_bytes = MS_PROOF_BYTES_MEASURED;
    // Garbled-circuit input = proof bits + public inputs (69 field elems).
    let input_bits = proof_bytes * 8 + MS_PUBLIC_INPUTS * 32;
    MsModel {
        trace_width,
        lde_log,
        node_hashes_per_query,
        leaf_hash_compressions_per_query: leaf_comp_per_query,
        total_compressions,
        ext_muls,
        ext_adds,
        proof_bytes_structural,
        proof_bytes,
        input_bits,
    }
}

pub fn ms_total_and(model: &MsModel, sha256_and: usize, ext_mul_and: usize, ext_add_and: usize) -> usize {
    model.total_compressions * sha256_and + model.ext_muls * ext_mul_and + model.ext_adds * ext_add_and
}

// ---------- published reference points (cross-checks, not our measurements) ----------

/// ePrint 2026/2877 (GOAT/Ziren WHIR over GF(2^128) + BLAKE3), as
/// summarised in its abstract/coverage: gate counts and table sizes at
/// 16 B/non-free gate, plus translated-Winternitz input publication.
pub struct PublishedRef {
    pub name: &'static str,
    pub and_gates: u64,
    pub input_bits: u64,
    pub published_table_gb: f64,
}
pub const WHIR_REFS: &[PublishedRef] = &[
    PublishedRef { name: "WHIR 2^18-row Keccak-f trace (2026/2877 line)", and_gates: 94_100_000, input_bits: 0, published_table_gb: 1.51 },
    PublishedRef { name: "WHIR recursive zkVM, 4 levels (ePrint 2026/2877)", and_gates: 175_400_000, input_bits: 520_832, published_table_gb: 2.81 },
    PublishedRef { name: "WHIR recursive zkVM, revised count (IACR news)", and_gates: 218_000_000, input_bits: 564_552, published_table_gb: 3.49 },
];
/// 2026/2877: 520,832 input bits -> 3.93 MvB translated Winternitz (41 std txs).
pub const WINTERNITZ_VB_PER_INPUT_BIT_CALIBRATED: f64 = 3_930_000.0 / 520_832.0;
/// Lamport lower bound from this repo's own scheme
/// (mastercoin-bitvm lamport.rs: one 32-byte preimage revealed per input
/// bit) + 1 push byte; script/hashes overhead only adds to this.
pub const LAMPORT_VB_PER_INPUT_BIT_FLOOR: f64 = 33.0;
/// Argo (ePrint 2026/049 / Argo MAC): arithmetic (non-Boolean) garbling of
/// a BN254 Groth16 verifier, ~21-25 MB garbling table. Boolean PFHG/HG
/// cannot use that encoding; included as the reference point that a
/// Groth16 *wrapper* would use instead of Boolean garbling. BitVM3's
/// Boolean garbled Groth16 is reported at ~42-50 GB per instance.
pub const ARGO_TABLE_MB: f64 = 25.0;
pub const BITVM3_BOOLEAN_GROTH16_GB: f64 = 42.0;
// Groth16 proof (BN254): pi_A (G1) + pi_B (G2) + pi_C (G1) compressed
// ~ 32 + 64 + 32 = 128 B, plus public inputs; model 8 public inputs x 32 B.
pub const GROTH16_INPUT_BITS: u64 = (128 + 8 * 32) * 8;

// ---------- on-chain dispute accounting ----------
// Worst-case dispute total, always Assert + Challenge + Disprove PLUS
// forced input publication, never Disprove alone (per job instruction).
// The three phase-constant figures are stated assumptions in the range
// published for BitVM2/3-style graphs (commitments in Assert, a small
// Challenge tx, one output-label preimage reveal in Disprove); the
// dominant term is input publication, which is computed per scheme.
pub const ASSERT_BASE_VB: u64 = 2_400;
pub const CHALLENGE_VB: u64 = 500;
pub const DISPROVE_VB: u64 = 300;

#[derive(Debug, Clone)]
pub struct OnChain {
    pub assert_vb: u64,
    pub challenge_vb: u64,
    pub input_publication_vb: u64,
    pub disprove_vb: u64,
    pub total_vb: u64,
    pub standard_txs_for_publication: u64,
}

pub fn on_chain(input_bits: u64, vb_per_bit: f64) -> OnChain {
    let input_publication_vb = (input_bits as f64 * vb_per_bit) as u64;
    OnChain {
        assert_vb: ASSERT_BASE_VB,
        challenge_vb: CHALLENGE_VB,
        input_publication_vb,
        disprove_vb: DISPROVE_VB,
        total_vb: ASSERT_BASE_VB + CHALLENGE_VB + DISPROVE_VB + input_publication_vb,
        // 100 kvB standardness cap per tx (Bitcoin Core default policy)
        standard_txs_for_publication: input_publication_vb.div_ceil(100_000),
    }
}

// ---------- feasibility thresholds ----------
pub const THRESH_OFFCHAIN_GIB: f64 = 2.0;
pub const THRESH_LIGHT_WATCHER_MIB: f64 = 64.0;
pub const THRESH_ONCHAIN_KVB: f64 = 200.0;
pub const THRESH_GARBLE_SECONDS_8C: f64 = 120.0;

pub fn table_bytes(and_gates: u64, bytes_per_and: usize, instances: u64) -> f64 {
    and_gates as f64 * bytes_per_and as f64 * instances as f64
}
/// Active input labels per instance: one 16-byte label per input bit.
/// This is only the label *transfer* size — it is not what an
/// evaluator/watcher must store to run the circuit (see
/// [`watcher_bytes`]) and not the translation table (see
/// [`input_translation_bytes`]).
pub fn input_label_bytes(input_bits: u64) -> f64 {
    input_bits as f64 * 16.0
}

/// Input translation table per instance: both labels (2 x 16 B) per
/// input bit, held by whichever party translates published input
/// bits into evaluator labels.
pub fn input_translation_bytes(input_bits: u64) -> f64 {
    input_bits as f64 * 32.0
}

/// Total per-instance data a light watcher/evaluator must hold to
/// evaluate the garbled circuit and extract the output (disprove)
/// label: the garbled tables (`gc.tables`, required by `evaluate`)
/// plus the active input labels. Input labels alone give no
/// evaluation or fraud-detection capability.
pub fn watcher_bytes(and_gates: u64, bytes_per_and: usize, input_bits: u64) -> f64 {
    table_bytes(and_gates, bytes_per_and, 1) + input_label_bytes(input_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whir_cross_check_16_bytes_per_gate() {
        for r in WHIR_REFS {
            let gb = r.and_gates as f64 * 16.0 / 1e9;
            assert!(
                (gb - r.published_table_gb).abs() / r.published_table_gb < 0.02,
                "{}: computed {gb:.3} GB vs published {} GB",
                r.name,
                r.published_table_gb
            );
        }
    }

    #[test]
    fn two_block_node_hash_is_counted() {
        assert_eq!(sha256_compressions_for_len(64), 2);
        assert_eq!(sha256_compressions_for_len(32), 1);
    }

    #[test]
    fn model_proof_within_repo_cap() {
        let m = mastercoin_stark_model(MS_TRACE_WIDTH);
        assert!(m.proof_bytes < 262_144, "model proof {} exceeds repo 256 KiB cap", m.proof_bytes);
        assert!(m.ext_muls > MS_CONSTRAINTS);
    }

    #[test]
    fn model_uses_pinned_width_and_measured_proof() {
        // air.rs WIDTH = C_RBITS + 16 = 608; params.rs PUBLIC_INPUTS_LEN = 69.
        assert_eq!(MS_TRACE_WIDTH, 608);
        assert_eq!(MS_PUBLIC_INPUTS, 69);
        assert_eq!(MS_INPUT_BITS_MEASURED, 1_924_328);
        let m = mastercoin_stark_model(MS_TRACE_WIDTH);
        assert_eq!(m.trace_width, 608);
        assert_eq!(m.proof_bytes, MS_PROOF_BYTES_MEASURED);
        assert_eq!(m.input_bits, MS_INPUT_BITS_MEASURED);
        // The structural count must stay a lower bound, never the headline.
        assert!(m.proof_bytes_structural < m.proof_bytes);
        // On-chain totals at the measured input size.
        let wots = on_chain(m.input_bits as u64, WINTERNITZ_VB_PER_INPUT_BIT_CALIBRATED);
        assert_eq!(wots.total_vb, 14_523_446);
        assert_eq!(wots.standard_txs_for_publication, 146);
        let lamp = on_chain(m.input_bits as u64, LAMPORT_VB_PER_INPUT_BIT_FLOOR);
        assert_eq!(lamp.total_vb, 63_506_024);
    }

    #[test]
    fn watcher_storage_includes_garbled_tables() {
        // Labels alone are the transfer size; a watcher that cannot
        // hold gc.tables cannot evaluate or produce a disprove label.
        assert_eq!(input_translation_bytes(100), 2.0 * input_label_bytes(100));
        for &(and_gates, bits) in &[(175_400_000u64, 520_832u64), (218_000_000, 564_552)] {
            let w = watcher_bytes(and_gates, 16, bits);
            assert!(w > table_bytes(and_gates, 16, 1));
            assert!(
                w / MIB > THRESH_LIGHT_WATCHER_MIB,
                "WHIR watcher storage {:.0} MiB must fail the 64 MiB sub-clause",
                w / MIB
            );
            assert!(input_label_bytes(bits) / MIB <= THRESH_LIGHT_WATCHER_MIB);
        }
    }

    #[test]
    fn on_chain_sums_all_phases() {
        let oc = on_chain(520_832, WINTERNITZ_VB_PER_INPUT_BIT_CALIBRATED);
        assert_eq!(oc.input_publication_vb, 3_930_000);
        assert_eq!(oc.total_vb, oc.assert_vb + oc.challenge_vb + oc.disprove_vb + oc.input_publication_vb);
    }
}
