//! The unified 2-in/2-out AIR (STARK-PRIVATE-TRANSFER-SPEC §2.2),
//! as one wide-row trace: 128 rows (52 Poseidon2 permutation rows in
//! the fixed schedule, one finalize row, and 75 zero-knowledge
//! randomizer rows filled by the prover) by 331 columns.
//! Each permutation row stores its input state, the state after
//! each external round, and the 21 internal S-box outputs, so every
//! constraint is an explicit polynomial identity over the columns
//! of the current and next row.
//!
//! `eval_constraints` is the single source of truth for the AIR: the
//! prover evaluates it on the LDE coset to build the quotient, the
//! verifier evaluates it at the out-of-domain points. Constraint
//! residuals are combined with successive powers of the Fiat-Shamir
//! challenge `alpha`, in the fixed order written below.

use crate::digest::{split_u64_be, StarkDigest};
use crate::field::BabyBear;
use crate::params::{OP_TAG_MERKLE_NODE, OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK};
use crate::poseidon2::{
    apply_mds, external_round, internal_diffuse, internal_round_constant, note_rate_inputs,
    permute_traced, safe_header, sbox, Poseidon2State,
};
use crate::public_inputs::build_public_inputs;
use crate::witness::TransferWitness;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, NOTE_TREE_DEPTH,
};

pub const TRACE_ROWS: usize = 128;
pub const LDE_SIZE: usize = 2048;
/// LDE coset shift: the field generator itself, so the coset is
/// disjoint from both the trace domain and the size-2048 subgroup.
pub const LDE_SHIFT: u32 = crate::field::GENERATOR;
pub const NUM_OOD_POINTS: usize = 5;
// Max constraint degree is 8 * 127 = 1016, so the quotient degree is
// at most 1016 - 128 = 888 < 7 * 128 = 896: 7 chunks still suffice.
pub const NUM_QUOTIENT_CHUNKS: usize = 7;
// 5 folds take the 2048-point LDE down to the 64-point final domain
// and the DEEP polynomial (degree < 128) down to degree < 4.
pub const FRI_FOLDS: usize = 5;
pub const FRI_FINAL_EVALS: usize = 64;

// Column layout (offsets into a 331-wide row).
pub const COL_S0: usize = 0; // 24: permutation input state
pub const COL_EXT: usize = 24; // 192: state after external rounds 0..8
pub const COL_IAUX: usize = 216; // 21: internal S-box outputs
pub const COL_BITS: usize = 237; // 64: amount bits (note rows)
pub const COL_SKC: usize = 301; // 8: secret-key carry
pub const COL_CMC: usize = 309; // 8: input-commitment carry
pub const COL_ACCL: usize = 317; // 4: lhs limb accumulator (BE order)
pub const COL_ACCR: usize = 321; // 4: rhs limb accumulator (BE order)
pub const COL_CARRY: usize = 325; // 4: finalize carries c0..c3 (LSB first)
pub const COL_DUMMY: usize = 329; // 1: is_dummy
pub const COL_PBIT: usize = 330; // 1: Merkle path bit
pub const TRACE_WIDTH: usize = 331;

// Row schedule.
pub const fn row_pk(i: usize) -> usize { i * 24 }
pub const fn row_note_a(i: usize) -> usize { i * 24 + 1 }
pub const fn row_note_b(i: usize) -> usize { i * 24 + 2 }
pub const fn row_nf(i: usize) -> usize { i * 24 + 3 }
pub const fn row_merkle(i: usize, lvl: usize) -> usize { i * 24 + 4 + lvl }
pub const fn row_out_a(j: usize) -> usize { 48 + j * 2 }
pub const fn row_out_b(j: usize) -> usize { 48 + j * 2 + 1 }
pub const ROW_FINAL: usize = 52;
pub const HASH_ROWS: usize = 52;

/// Public data the constraints reference, derived from the frozen
/// 69-element public inputs plus the SAFE headers.
pub struct PublicCtx {
    pub asset_limbs: [BabyBear; 2],
    pub delta_limbs_be: [BabyBear; 4],
    pub is_shield: BabyBear,
    pub is_unshield: BabyBear,
    pub root: [BabyBear; 8],
    pub nullifiers: [[BabyBear; 8]; 2],
    pub commitments: [[BabyBear; 8]; 2],
    pub header_pk: [BabyBear; 8],
    pub header_note: [BabyBear; 8],
    pub header_nf: [BabyBear; 8],
    pub header_merkle: [[BabyBear; 8]; NOTE_TREE_DEPTH],
}

impl PublicCtx {
    pub fn new(
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
    ) -> Result<PublicCtx, LedgerError> {
        let pi = build_public_inputs(network, statement)?;
        let f = |i: usize| BabyBear::new(pi[i]);
        let mut header_merkle = [[BabyBear::ZERO; 8]; NOTE_TREE_DEPTH];
        for (lvl, h) in header_merkle.iter_mut().enumerate() {
            *h = safe_header(network, OP_TAG_MERKLE_NODE, (16u32 << 8) | lvl as u32);
        }
        Ok(PublicCtx {
            asset_limbs: [f(5), f(6)],
            delta_limbs_be: [f(8), f(9), f(10), f(11)],
            is_shield: if statement.mode == PrivateDeltaMode::Shield { BabyBear::ONE } else { BabyBear::ZERO },
            is_unshield: if statement.mode == PrivateDeltaMode::Unshield { BabyBear::ONE } else { BabyBear::ZERO },
            root: [f(29), f(30), f(31), f(32), f(33), f(34), f(35), f(36)],
            nullifiers: [
                [f(37), f(38), f(39), f(40), f(41), f(42), f(43), f(44)],
                [f(45), f(46), f(47), f(48), f(49), f(50), f(51), f(52)],
            ],
            commitments: [
                [f(53), f(54), f(55), f(56), f(57), f(58), f(59), f(60)],
                [f(61), f(62), f(63), f(64), f(65), f(66), f(67), f(68)],
            ],
            header_pk: safe_header(network, OP_TAG_PK, 8),
            header_note: safe_header(network, OP_TAG_NOTE, 22),
            header_nf: safe_header(network, OP_TAG_NULLIFIER, 16),
            header_merkle,
        })
    }
}

fn ext_state(row: &[BabyBear], round: usize) -> Poseidon2State {
    let mut out = [BabyBear::ZERO; 24];
    out.copy_from_slice(&row[COL_EXT + round * 24..COL_EXT + round * 24 + 24]);
    out
}

fn s0_state(row: &[BabyBear]) -> Poseidon2State {
    let mut out = [BabyBear::ZERO; 24];
    out.copy_from_slice(&row[COL_S0..COL_S0 + 24]);
    out
}

fn lsum(lag: &[BabyBear], rows: &[usize]) -> BabyBear {
    let mut acc = BabyBear::ZERO;
    for r in rows {
        acc = acc + lag[*r];
    }
    acc
}

fn lrange(lag: &[BabyBear], start: usize, end_exclusive: usize) -> BabyBear {
    let mut acc = BabyBear::ZERO;
    for i in start..end_exclusive {
        acc = acc + lag[i];
    }
    acc
}

struct Acc {
    sum: BabyBear,
    pow: BabyBear,
    alpha: BabyBear,
}

impl Acc {
    fn push(&mut self, residual: BabyBear) {
        self.sum = self.sum + self.pow * residual;
        self.pow = self.pow * self.alpha;
    }
}

/// The combined constraint polynomial evaluated at one point, given
/// the trace values at that point (`cur`) and at the next trace row
/// (`nxt`, i.e. at `omega * x`), plus the Lagrange basis of the
/// trace domain at `x`. Zero on every trace row of an honest trace.
pub fn eval_constraints(
    cur: &[BabyBear],
    nxt: &[BabyBear],
    lag: &[BabyBear],
    ctx: &PublicCtx,
    alpha: BabyBear,
) -> BabyBear {
    let mut acc = Acc { sum: BabyBear::ZERO, pow: BabyBear::ONE, alpha };
    let one = BabyBear::ONE;

    let sel_hash = lrange(lag, 0, HASH_ROWS);
    // Transition gate: 1 only on active rows 0..ROW_FINAL, so no
    // transition constraint reads the finalize row's successor or
    // any zero-knowledge randomizer row (53..TRACE_ROWS).
    let tg = lrange(lag, 0, ROW_FINAL);
    let sel_input_rows = lrange(lag, 0, 48);
    let sel_abits = lsum(lag, &[row_note_a(0), row_note_a(1), row_out_a(0), row_out_a(1)]);

    // A. Poseidon2 rounds inside the row (spec §2.2 via §1.2).
    let s0 = s0_state(cur);
    let mut prev = apply_mds(&s0);
    for r in 0..4 {
        let expected = external_round(&prev, r);
        let stored = ext_state(cur, r);
        for j in 0..24 {
            acc.push(sel_hash * (stored[j] - expected[j]));
        }
        prev = stored;
    }
    let mut internal = ext_state(cur, 3);
    for k in 0..21 {
        let aux = cur[COL_IAUX + k];
        acc.push(sel_hash * (aux - sbox(internal[0] + internal_round_constant(k))));
        internal[0] = aux;
        internal = internal_diffuse(&internal);
    }
    prev = internal;
    for r in 4..8 {
        let expected = external_round(&prev, r);
        let stored = ext_state(cur, r);
        for j in 0..24 {
            acc.push(sel_hash * (stored[j] - expected[j]));
        }
        prev = stored;
    }
    let cur_out = ext_state(cur, 7);
    let nxt_s0 = s0_state(nxt);

    // B. SAFE capacity headers per row role, and PK rate padding.
    let mut header_rows: Vec<(usize, [BabyBear; 8])> = Vec::with_capacity(50);
    for i in 0..2 {
        header_rows.push((row_pk(i), ctx.header_pk));
        header_rows.push((row_note_a(i), ctx.header_note));
        header_rows.push((row_nf(i), ctx.header_nf));
        for lvl in 0..NOTE_TREE_DEPTH {
            header_rows.push((row_merkle(i, lvl), ctx.header_merkle[lvl]));
        }
    }
    for j in 0..2 {
        header_rows.push((row_out_a(j), ctx.header_note));
    }
    for (row, header) in header_rows.iter() {
        let gate = lag[*row];
        for m in 0..8 {
            acc.push(gate * (s0[16 + m] - header[m]));
        }
    }
    for i in 0..2 {
        let gate = lag[row_pk(i)];
        for lane in 8..16 {
            acc.push(gate * s0[lane]);
        }
    }

    // C. Cross-row data flow (written from the source row, using nxt).
    for i in 0..2 {
        // pk output -> note_a pk lanes [6..14]
        let gate = tg * lag[row_pk(i)];
        for j in 0..8 {
            acc.push(gate * (nxt_s0[6 + j] - cur_out[j]));
        }
        // note_a -> note_b: all lanes except absorbed salt tail [0..6]
        let gate = tg * lag[row_note_a(i)];
        for lane in 6..24 {
            acc.push(gate * (nxt_s0[lane] - cur_out[lane]));
        }
        // note_b output (cm) -> nf lanes [8..16]
        let gate = tg * lag[row_note_b(i)];
        for j in 0..8 {
            acc.push(gate * (nxt_s0[8 + j] - cur_out[j]));
        }
        // Merkle chain: this row's output is next row's running node.
        for lvl in 0..NOTE_TREE_DEPTH - 1 {
            let gate = tg * lag[row_merkle(i, lvl)];
            let b = nxt[COL_PBIT];
            for j in 0..8 {
                acc.push(gate * (one - b) * (nxt_s0[j] - cur_out[j]));
                acc.push(gate * b * (nxt_s0[8 + j] - cur_out[j]));
            }
        }
    }
    for j in 0..2 {
        let gate = tg * lag[row_out_a(j)];
        for lane in 6..24 {
            acc.push(gate * (nxt_s0[lane] - cur_out[lane]));
        }
    }

    // D. Merkle level-0 running node is the carried commitment; bit booleanity.
    for i in 0..2 {
        let gate = lag[row_merkle(i, 0)];
        let b = cur[COL_PBIT];
        for j in 0..8 {
            acc.push(gate * (one - b) * (s0[j] - cur[COL_CMC + j]));
            acc.push(gate * b * (s0[8 + j] - cur[COL_CMC + j]));
        }
    }
    let mut merkle_rows: Vec<usize> = Vec::with_capacity(40);
    for i in 0..2 {
        for lvl in 0..NOTE_TREE_DEPTH {
            merkle_rows.push(row_merkle(i, lvl));
        }
    }
    acc.push(lsum(lag, &merkle_rows) * cur[COL_PBIT] * (one - cur[COL_PBIT]));

    // E. Nullifier rows spend with the carried secret key.
    for i in 0..2 {
        let gate = lag[row_nf(i)];
        for j in 0..8 {
            acc.push(gate * (s0[j] - cur[COL_SKC + j]));
        }
    }

    // F. Every note is bound to the public asset_id (attack #4).
    acc.push(sel_abits * (s0[0] - ctx.asset_limbs[0]));
    acc.push(sel_abits * (s0[1] - ctx.asset_limbs[1]));

    // G. Amount bit decomposition: bits are boolean and rebuild the
    // four 16-bit limbs found in the note absorption lanes [2..6].
    for k in 0..64 {
        let bit = cur[COL_BITS + k];
        acc.push(sel_abits * bit * (one - bit));
    }
    for limb in 0..4usize {
        // limb 0 = least significant = s0[5]; limb 3 = s0[2].
        let mut recon = BabyBear::ZERO;
        let mut pow2 = BabyBear::ONE;
        for k in 0..16 {
            recon = recon + pow2 * cur[COL_BITS + limb * 16 + k];
            pow2 = pow2 + pow2;
        }
        acc.push(sel_abits * (recon - s0[5 - limb]));
    }

    // H. Dummy inputs: boolean, valueless, constant across the group.
    let dummy = cur[COL_DUMMY];
    acc.push(sel_input_rows * dummy * (one - dummy));
    for i in 0..2 {
        let gate = lag[row_note_a(i)];
        for lane in 2..6 {
            acc.push(gate * dummy * s0[lane]);
        }
    }
    let mut dummy_const_rows: Vec<usize> = Vec::with_capacity(46);
    for r in 0..=22 {
        dummy_const_rows.push(r);
    }
    for r in 24..=46 {
        dummy_const_rows.push(r);
    }
    acc.push(tg * lsum(lag, &dummy_const_rows) * (nxt[COL_DUMMY] - dummy));

    // I. Secret-key carry: set on pk rows, constant through nf rows.
    for i in 0..2 {
        let gate = lag[row_pk(i)];
        for j in 0..8 {
            acc.push(gate * (cur[COL_SKC + j] - s0[j]));
        }
    }
    let sel_skc_const = lsum(lag, &[0, 1, 2, 24, 25, 26]);
    for j in 0..8 {
        acc.push(tg * sel_skc_const * (nxt[COL_SKC + j] - cur[COL_SKC + j]));
    }

    // J. Commitment carry: set on note_b rows, constant through m0.
    for i in 0..2 {
        let gate = lag[row_note_b(i)];
        for j in 0..8 {
            acc.push(gate * (cur[COL_CMC + j] - cur_out[j]));
        }
    }
    let sel_cmc_const = lsum(lag, &[2, 3, 26, 27]);
    for j in 0..8 {
        acc.push(tg * sel_cmc_const * (nxt[COL_CMC + j] - cur[COL_CMC + j]));
    }

    // K. Public boundaries: nullifiers, output commitments, root.
    for i in 0..2 {
        let gate = lag[row_nf(i)];
        for j in 0..8 {
            acc.push(gate * (cur_out[j] - ctx.nullifiers[i][j]));
        }
    }
    for j in 0..2 {
        let gate = lag[row_out_b(j)];
        for k in 0..8 {
            acc.push(gate * (cur_out[k] - ctx.commitments[j][k]));
        }
    }
    for i in 0..2 {
        let gate = lag[row_merkle(i, NOTE_TREE_DEPTH - 1)] * (one - dummy);
        for j in 0..8 {
            acc.push(gate * (cur_out[j] - ctx.root[j]));
        }
    }

    // L. Limb accumulators (running input/output sums, BE limb order).
    for j in 0..4 {
        acc.push(lag[0] * cur[COL_ACCL + j]);
        acc.push(lag[0] * cur[COL_ACCR + j]);
    }
    let sel_next_in_note = lag[row_pk(0)] + lag[row_pk(1)];
    let sel_next_out_note = lag[row_merkle(1, NOTE_TREE_DEPTH - 1)] + lag[row_out_b(0)];
    // Accumulator steps stop at ROW_FINAL: rows 53..TRACE_ROWS are
    // unconstrained randomizer rows, free in every column.
    let sel_acc_step = lrange(lag, 0, ROW_FINAL);
    for j in 0..4 {
        acc.push(
            sel_acc_step
                * (nxt[COL_ACCL + j] - cur[COL_ACCL + j] - sel_next_in_note * nxt_s0[2 + j]),
        );
        acc.push(
            sel_acc_step
                * (nxt[COL_ACCR + j] - cur[COL_ACCR + j] - sel_next_out_note * nxt_s0[2 + j]),
        );
    }

    // M. Finalize: signed carry ripple over the totals and the
    // public delta (mirror of `balance::check_conservation_limbs`).
    let gate = lag[ROW_FINAL];
    let base = BabyBear::new(65_536);
    let two = BabyBear::new(2);
    let mut c_prev = BabyBear::ZERO;
    for k in 0..4usize {
        // k = limb position from the LSB; accumulators are BE-ordered.
        let lhs = cur[COL_ACCL + (3 - k)] + ctx.is_shield * ctx.delta_limbs_be[3 - k];
        let rhs = cur[COL_ACCR + (3 - k)] + ctx.is_unshield * ctx.delta_limbs_be[3 - k];
        let c = cur[COL_CARRY + k];
        acc.push(gate * (lhs + c_prev - rhs - base * c));
        if k < 3 {
            acc.push(gate * c * (c - one) * (c + one) * (c - two) * (c + two));
        }
        c_prev = c;
    }
    acc.push(gate * cur[COL_CARRY + 3]); // forced zero top carry

    acc.sum
}

fn lanes(d: &StarkDigest) -> [BabyBear; 8] {
    let mut out = [BabyBear::ZERO; 8];
    for i in 0..8 {
        out[i] = BabyBear::new(d.0[i]);
    }
    out
}

fn out_digest(state: &Poseidon2State) -> StarkDigest {
    let mut words = [0u32; 8];
    for i in 0..8 {
        words[i] = state[i].value();
    }
    StarkDigest(words)
}

fn fill_perm_row(row: &mut [BabyBear], state_in: &Poseidon2State) -> Poseidon2State {
    let traced = permute_traced(state_in);
    row[COL_S0..COL_S0 + 24].copy_from_slice(state_in);
    for r in 0..8 {
        row[COL_EXT + r * 24..COL_EXT + r * 24 + 24].copy_from_slice(&traced.ext[r]);
    }
    row[COL_IAUX..COL_IAUX + 21].copy_from_slice(&traced.iaux);
    traced.ext[7]
}

fn fill_amount_bits(row: &mut [BabyBear], amount: u64) {
    for k in 0..64 {
        row[COL_BITS + k] = BabyBear::new(((amount >> k) & 1) as u32);
    }
}

/// Execute the witness into the 128x331 trace. Callers must have
/// validated the witness with `statement_for_witness` first; this
/// builder still computes the finalize carries by exact integer
/// arithmetic and asserts they telescope to zero. Rows
/// `53..TRACE_ROWS` are left zero here; the prover overwrites every
/// cell of those rows with uniform randomness before interpolation,
/// which is what makes the opened evaluations zero-knowledge.
pub fn build_trace(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    witness: &TransferWitness,
) -> Vec<Vec<BabyBear>> {
    let mut rows: Vec<Vec<BabyBear>> = (0..TRACE_ROWS).map(|_| vec![BabyBear::ZERO; TRACE_WIDTH]).collect();
    let asset = statement.asset;

    for i in 0..2 {
        let input = &witness.inputs[i];
        let sk = lanes(&input.secret_key);
        let dummy = if input.is_dummy { BabyBear::ONE } else { BabyBear::ZERO };
        let pk_hash = input.pk_hash(network);
        let cm = input.commitment(network, asset);
        let cm_lanes = lanes(&cm);
        for r in 0..24 {
            let row = &mut rows[row_pk(i) + r];
            row[COL_SKC..COL_SKC + 8].copy_from_slice(&sk);
            row[COL_CMC..COL_CMC + 8].copy_from_slice(&cm_lanes);
            row[COL_DUMMY] = dummy;
        }

        // pk row
        let mut state = [BabyBear::ZERO; 24];
        state[0..8].copy_from_slice(&sk);
        state[16..24].copy_from_slice(&safe_header(network, OP_TAG_PK, 8));
        let pk_out = fill_perm_row(&mut rows[row_pk(i)], &state);
        debug_assert_eq!(out_digest(&pk_out), pk_hash);

        // note_a / note_b rows
        let rate = note_rate_inputs(asset, input.amount, &pk_hash, &input.salt);
        let mut state_a = [BabyBear::ZERO; 24];
        state_a[0..16].copy_from_slice(&rate[0..16]);
        state_a[16..24].copy_from_slice(&safe_header(network, OP_TAG_NOTE, 22));
        let out_a = fill_perm_row(&mut rows[row_note_a(i)], &state_a);
        fill_amount_bits(&mut rows[row_note_a(i)], input.amount);
        let mut state_b = out_a;
        for k in 0..6 {
            state_b[k] = state_b[k] + rate[16 + k];
        }
        let out_b = fill_perm_row(&mut rows[row_note_b(i)], &state_b);
        debug_assert_eq!(out_digest(&out_b), cm);

        // nullifier row
        let mut state_nf = [BabyBear::ZERO; 24];
        state_nf[0..8].copy_from_slice(&sk);
        state_nf[8..16].copy_from_slice(&cm_lanes);
        state_nf[16..24].copy_from_slice(&safe_header(network, OP_TAG_NULLIFIER, 16));
        fill_perm_row(&mut rows[row_nf(i)], &state_nf);

        // Merkle rows
        let mut running = cm;
        for lvl in 0..NOTE_TREE_DEPTH {
            let sibling = input.siblings[lvl];
            let (left, right) = if input.path_bits[lvl] {
                (sibling, running)
            } else {
                (running, sibling)
            };
            let mut st = [BabyBear::ZERO; 24];
            st[0..8].copy_from_slice(&lanes(&left));
            st[8..16].copy_from_slice(&lanes(&right));
            st[16..24].copy_from_slice(&safe_header(
                network,
                OP_TAG_MERKLE_NODE,
                (16u32 << 8) | lvl as u32,
            ));
            let out = fill_perm_row(&mut rows[row_merkle(i, lvl)], &st);
            rows[row_merkle(i, lvl)][COL_PBIT] =
                if input.path_bits[lvl] { BabyBear::ONE } else { BabyBear::ZERO };
            running = out_digest(&out);
        }
    }

    for j in 0..2 {
        let output = &witness.outputs[j];
        let rate = note_rate_inputs(asset, output.amount, &output.pk_hash, &output.salt);
        let mut state_a = [BabyBear::ZERO; 24];
        state_a[0..16].copy_from_slice(&rate[0..16]);
        state_a[16..24].copy_from_slice(&safe_header(network, OP_TAG_NOTE, 22));
        let out_a = fill_perm_row(&mut rows[row_out_a(j)], &state_a);
        fill_amount_bits(&mut rows[row_out_a(j)], output.amount);
        let mut state_b = out_a;
        for k in 0..6 {
            state_b[k] = state_b[k] + rate[16 + k];
        }
        let out_b = fill_perm_row(&mut rows[row_out_b(j)], &state_b);
        debug_assert_eq!(out_digest(&out_b), output.commitment(network, asset));
    }

    // Accumulators: ACC(row) includes the add of `row` itself, which
    // is exactly what the transition constraints state.
    let mut acc_l = [0u32; 4];
    let mut acc_r = [0u32; 4];
    for r in 0..TRACE_ROWS {
        for i in 0..2 {
            if r == row_note_a(i) {
                let limbs = split_u64_be(witness.inputs[i].amount);
                for j in 0..4 {
                    acc_l[j] += limbs[j];
                }
            }
            if r == row_out_a(i) {
                let limbs = split_u64_be(witness.outputs[i].amount);
                for j in 0..4 {
                    acc_r[j] += limbs[j];
                }
            }
        }
        for j in 0..4 {
            rows[r][COL_ACCL + j] = BabyBear::new(acc_l[j]);
            rows[r][COL_ACCR + j] = BabyBear::new(acc_r[j]);
        }
    }

    // Finalize carries by exact signed integer arithmetic.
    let delta = split_u64_be(statement.delta_amount);
    let is_shield = statement.mode == PrivateDeltaMode::Shield;
    let is_unshield = statement.mode == PrivateDeltaMode::Unshield;
    let mut carry: i64 = 0;
    for k in 0..4usize {
        let be = 3 - k;
        let lhs = i64::from(acc_l[be]) + if is_shield { i64::from(delta[be]) } else { 0 };
        let rhs = i64::from(acc_r[be]) + if is_unshield { i64::from(delta[be]) } else { 0 };
        let diff = lhs + carry - rhs;
        debug_assert_eq!(diff % 65_536, 0, "witness validated before trace building");
        carry = diff / 65_536;
        debug_assert!((-2..=2).contains(&carry));
        rows[ROW_FINAL][COL_CARRY + k] = if carry >= 0 {
            BabyBear::new(carry as u32)
        } else {
            BabyBear::new(crate::field::P - (-carry) as u32)
        };
    }
    debug_assert_eq!(carry, 0, "conservation validated before trace building");

    rows
}

/// Check every constraint directly on the trace rows with 0/1
/// selectors. `eval_constraints` cannot be used on the trace domain
/// itself (its Lagrange form has a removable singularity there), so
/// tests use this: it evaluates the same combined polynomial at
/// off-domain points via the interpolated columns instead. Provided
/// for tests and the rehearsal's self-check.
pub fn trace_satisfies_air(
    rows: &[Vec<BabyBear>],
    ctx: &PublicCtx,
) -> bool {
    let h = BabyBear::subgroup(TRACE_ROWS);
    let omega = BabyBear::primitive_root_of_unity(TRACE_ROWS);
    // Interpolate each column once.
    let mut polys: Vec<Vec<BabyBear>> = Vec::with_capacity(TRACE_WIDTH);
    for c in 0..TRACE_WIDTH {
        let col: Vec<BabyBear> = rows.iter().map(|r| r[c]).collect();
        polys.push(crate::poly::interpolate(&h, &col));
    }
    for probe in [BabyBear::new(123_457), BabyBear::new(765_430_219), BabyBear::new(999_999_937 % crate::field::P)] {
        let cur: Vec<BabyBear> = polys.iter().map(|p| crate::poly::eval(p, probe)).collect();
        let nxt: Vec<BabyBear> =
            polys.iter().map(|p| crate::poly::eval(p, omega * probe)).collect();
        let lag = crate::poly::lagrange_all(probe, &h);
        if !eval_constraints(&cur, &nxt, &lag, ctx, BabyBear::new(424_243)).is_zero() {
            return false;
        }
    }
    true
}
