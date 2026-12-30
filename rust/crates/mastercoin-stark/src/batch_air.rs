//! Narrow degree-3-style `BatchTransferAir` (`MCPT` v2, slice
//! 2A-2; STARK-BATCHING-DESIGN §1.1): `N` sequential 2-in/2-out
//! transfers stacked vertically in one trace of height
//! `next_pow2(max(512, 276 * N))`, `N` in `1..=100`.
//!
//! Geometry: `WIDTH = 148` = 120 Poseidon2 columns + 28
//! register/schedule columns. Each `Poseidon2BabyBear<24>`
//! permutation — bit-for-bit the v1 permutation behind
//! `hash_pk`/`hash_note`/`hash_nullifier`/`hash_merkle_digest`,
//! including the v1 SAFE headers, so v2 spends the same notes as
//! v1 — runs over 5 rows: rows 0-1 carry the 4 initial full rounds
//! (2 per row), row 2 carries all 21 partial rounds, rows 3-4
//! carry the 4 ending full rounds. Per transfer: `52 * 5 + 16 =
//! 276` rows (52 permutations + 16 amount-limb range rows).
//!
//! Every S-box lane commits `SBOX_REGISTERS = 2` intermediates.
//! The second full round of a segment commits `x^3` and `x^6`
//! (assertions `x3 = x^3`, `x6 = x3^2`, output `x6 * x`), keeping
//! the S-box assertion degree at 3 and its output expression at
//! degree 2, so output bindings multiplied by a schedule flag
//! stay at degree 3. The first full round commits `x^3` and the
//! post-S-box `x^7` lane, which is what lets the next round's
//! S-box input remain a degree-1 linear form in columns.
//!
//! Scheduling without v1's degree-7 bit-product row selectors:
//! the row schedule (phase, next-op setup flags, bank keep/load
//! flags, event flags) and the per-transfer statement lanes
//! (asset, signed delta contribution, the contextual digest to
//! bind — nullifier, output commitment, or Merkle root) are
//! carried in Plonky3 *periodic columns* of period equal to the
//! trace height. Periodic columns are public data both sides
//! recompute from `(network, roots, statements)`; they are never
//! committed, so they bind the trace to the statements exactly
//! like public inputs, one row at a time, without widening the
//! trace or blowing up `num_public_values`. The 22 actual public
//! inputs carry `PROTO_V2_0/1`, the network/`chain_id`, `N`, and
//! `pi_batch_digest` over the root table and every statement, so
//! the Fiat-Shamir transcript also binds the whole batch.
//!
//! One honest deviation from the design's shorthand: segment
//! assertions are gated by a periodic phase flag, so a gated
//! cubic S-box assertion has formal symbolic degree 4 even though
//! every S-box chain itself is degree <= 3 via its two registers.
//! Under `p3-uni-stark =0.8.0`'s quotient sizing
//! (`1 << (log2_ceil((degree + is_zk) - 1) + is_zk)`) degree 4
//! and degree 3 both yield 8 quotient chunks under the hiding
//! PCS, so the proof size is the degree-3 size the spec budgets;
//! v1's degree 9 yields 32. Nothing may exceed that budget:
//! every other assertion in this AIR is degree <= 3 by
//! construction.

use std::borrow::Cow;

use crate::air::{round_constants, LinearLayers, HALF_FULL, PARTIAL, W};
use crate::config::Val;
use crate::digest::{split_u64_be, StarkDigest};
use crate::params::{
    batch_trace_height, BATCH_PUBLIC_INPUTS_LEN, BATCH_ROWS_PER_TRANSFER, OP_TAG_MERKLE_NODE,
    OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK, PROTO_0, PROTO_1, PROTO_V2_0, PROTO_V2_1,
};
use crate::poseidon2::{absorb, digest_lanes, sponge_init, Poseidon2State};
use crate::sha256::sha256;
use crate::witness::TransferWitness;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
    MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS, NOTE_TREE_DEPTH,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::RoundConstants;

/// Committed S-box intermediates per lane (spec §1.1).
pub const SBOX_REGISTERS: usize = 2;

// Poseidon2 columns (120): segment-start state, then for the two
// full rounds of a segment round A (`x^3`, post-S-box `x^7`) and
// round B (`x^3`, `x^6`), 24 lanes each.
pub const C_ST: usize = 0; // [24]
pub const C_AX3: usize = C_ST + 24; // [24]
pub const C_AP: usize = C_AX3 + 24; // [24]
pub const C_BX3: usize = C_AP + 24; // [24]
pub const C_BX6: usize = C_BX3 + 24; // [24]
pub const P_COLS: usize = C_BX6 + 24;

// Side columns (28): three 8-lane register banks + the 4-limb
// conservation accumulator. Bank roles rotate by schedule (see
// `build_schedule` / the periodic keep flags):
//  A: input secret key, then Merkle running node / fold output,
//     then an output `pk_hash` at its Note1 setup row.
//  B: amount limbs (lanes 0..4, LSB first) before Note1, then
//     the note salt, then the input commitment, then Merkle
//     siblings. On the final row of a transfer B/C carry the
//     conservation carry bits instead (both banks are dead then).
//  C: lane 0 = input dummy flag, lane 1 = Merkle path bit.
pub const C_A: usize = P_COLS; // [8]
pub const C_B: usize = C_A + 8; // [8]
pub const C_C: usize = C_B + 8; // [8]
pub const C_ACC: usize = C_C + 8; // [4]
pub const WIDTH: usize = C_ACC + 4;

const _: () = assert!(P_COLS == 120);
const _: () = assert!(WIDTH == 148);

/// Column layout inside the partial-round row: the register area
/// is reused as 21 consecutive `(x^3, post-sbox)` pairs starting
/// at `C_AX3`.
pub const fn partial_x3_col(round: usize) -> usize {
    C_AX3 + 2 * round
}
pub const fn partial_post_col(round: usize) -> usize {
    C_AX3 + 2 * round + 1
}

// Periodic-column indices. Every periodic column has length =
// trace height (period == height, a power of two dividing the
// height), value defined per row by `build_periodic_columns`.
pub const P_PH0: usize = 0;
pub const P_PH1: usize = 1;
pub const P_PH2: usize = 2;
pub const P_PH3: usize = 3;
pub const P_PH4: usize = 4;
pub const P_NET: usize = 5;
pub const P_CHAIN_HI: usize = 6;
pub const P_CHAIN_LO: usize = 7;
pub const P_ASSET_HI: usize = 8;
pub const P_ASSET_LO: usize = 9;
pub const P_DCONTRIB: usize = 10; // [4] signed delta limbs, LSB first
pub const P_STMT8: usize = P_DCONTRIB + 4; // [8] digest to bind on this row
pub const P_NX_PK: usize = P_STMT8 + 8;
pub const P_NX_N1I: usize = P_NX_PK + 1;
pub const P_NX_N1O: usize = P_NX_N1I + 1;
pub const P_NX_N2: usize = P_NX_N1O + 1;
pub const P_NX_NF: usize = P_NX_N2 + 1;
pub const P_NX_MERK: usize = P_NX_NF + 1;
pub const P_NX_MERK_FIRST: usize = P_NX_MERK + 1;
pub const P_NX_MERK_LEVEL: usize = P_NX_MERK_FIRST + 1;
pub const P_EV_BIND_OUT: usize = P_NX_MERK_LEVEL + 1;
pub const P_EV_LOAD_A_OUT: usize = P_EV_BIND_OUT + 1;
pub const P_EV_CHECK_ROOT: usize = P_EV_LOAD_A_OUT + 1;
pub const P_RG: usize = P_EV_CHECK_ROOT + 1; // [4] range-row limb one-hot
pub const P_EV_CONS: usize = P_RG + 4;
pub const P_EV_SEED: usize = P_EV_CONS + 1;
pub const P_KEEP_A: usize = P_EV_SEED + 1;
pub const P_KEEP_B: usize = P_KEEP_A + 1;
pub const P_KEEP_DUMMY: usize = P_KEEP_B + 1;
pub const P_KEEP_ACC: usize = P_KEEP_DUMMY + 1;
pub const NUM_PERIODIC: usize = P_KEEP_ACC + 1;

/// One scheduled operation inside a transfer. Permutation ops
/// occupy 5 rows; `Range` occupies 1 row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BatchOp {
    /// Amount-limb range row: `note` in `0..4` (`0,1` inputs,
    /// `2,3` outputs), `limb` in `0..4` (LSB first).
    Range { note: u8, limb: u8 },
    Pk(u8),
    Note1In(u8),
    Note2In(u8),
    Nf(u8),
    Merkle { input: u8, level: u8 },
    Note1Out(u8),
    Note2Out(u8),
    Pad,
}

impl BatchOp {
    pub fn is_perm(self) -> bool {
        !matches!(self, BatchOp::Range { .. } | BatchOp::Pad)
    }
}

/// One trace row of the batch schedule.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScheduleRow {
    /// Transfer index, or `usize::MAX` on padding rows.
    pub transfer: usize,
    pub op: BatchOp,
    /// Row within a permutation (`0..5`); `0` on range/pad rows.
    pub phase: u8,
}

/// The 276-row op sequence of one transfer, in execution order:
/// per input `Range x4, Pk, Note1, Note2, Nf, Merkle x20`, then
/// per output `Range x4, Note1, Note2`.
pub fn transfer_ops() -> Vec<BatchOp> {
    let mut ops = Vec::with_capacity(68);
    for i in 0..2u8 {
        for limb in 0..4u8 {
            ops.push(BatchOp::Range { note: i, limb });
        }
        ops.push(BatchOp::Pk(i));
        ops.push(BatchOp::Note1In(i));
        ops.push(BatchOp::Note2In(i));
        ops.push(BatchOp::Nf(i));
        for level in 0..20u8 {
            ops.push(BatchOp::Merkle { input: i, level });
        }
    }
    for j in 0..2u8 {
        for limb in 0..4u8 {
            ops.push(BatchOp::Range { note: 2 + j, limb });
        }
        ops.push(BatchOp::Note1Out(j));
        ops.push(BatchOp::Note2Out(j));
    }
    ops
}

/// Full schedule for `n` transfers at the frozen trace height.
pub fn build_schedule(n: usize) -> Vec<ScheduleRow> {
    let height = batch_trace_height(n).expect("n >= 1");
    let mut rows = Vec::with_capacity(height);
    let ops = transfer_ops();
    for t in 0..n {
        for op in &ops {
            if op.is_perm() {
                for phase in 0..5u8 {
                    rows.push(ScheduleRow { transfer: t, op: *op, phase });
                }
            } else {
                rows.push(ScheduleRow { transfer: t, op: *op, phase: 0 });
            }
        }
    }
    debug_assert_eq!(rows.len(), BATCH_ROWS_PER_TRANSFER * n);
    while rows.len() < height {
        rows.push(ScheduleRow { transfer: usize::MAX, op: BatchOp::Pad, phase: 0 });
    }
    rows
}

/// `pi_batch_digest = SHA256("MCL1-STARK-v2-PI" || network ||
/// chain_id || root_table || statements[0..N])` (spec §1.1), with
/// the exact byte layout frozen here: network tag (1 B) ||
/// `chain_id` (4 B BE) || root count (1 B) || roots (32 B each)
/// || per statement: asset (4 B BE) || mode tag (1 B) || delta
/// (8 B BE) || account flag (1 B; `1` followed by the 33 raw
/// account bytes) || Merkle root (32 B) || nullifiers (64 B) ||
/// new commitments (64 B). Callers canonicalize the digests
/// first (`build_batch_public_inputs` does); this function hashes
/// the bytes it is given.
pub fn pi_batch_digest(
    network: LedgerNetwork,
    roots: &[[u8; 32]],
    statements: &[PrivateTransferStatement],
) -> [u8; 32] {
    let mut data = Vec::new();
    data.extend_from_slice(b"MCL1-STARK-v2-PI");
    data.push(network.tag_byte());
    data.extend_from_slice(&network.chain_id().to_be_bytes());
    data.push(roots.len() as u8);
    for r in roots {
        data.extend_from_slice(r);
    }
    for s in statements {
        data.extend_from_slice(&s.asset.to_be_bytes());
        data.push(s.mode.tag_byte());
        data.extend_from_slice(&s.delta_amount.to_be_bytes());
        match &s.bound_account {
            Some(a) => {
                data.push(1);
                data.extend_from_slice(a);
            }
            None => data.push(0),
        }
        data.extend_from_slice(&s.merkle_root);
        data.extend_from_slice(&s.nullifiers[0]);
        data.extend_from_slice(&s.nullifiers[1]);
        data.extend_from_slice(&s.new_commitments[0]);
        data.extend_from_slice(&s.new_commitments[1]);
    }
    sha256(&data)
}

/// The digest as 16 big-endian `u16` limbs (canonical BabyBear
/// words), the form carried in the public inputs.
pub fn pi_batch_digest_limbs(digest: &[u8; 32]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for i in 0..16 {
        out[i] = (u32::from(digest[2 * i]) << 8) | u32::from(digest[2 * i + 1]);
    }
    out
}

/// The 22 batch public inputs (see `BATCH_PUBLIC_INPUTS_LEN`).
/// Every root / statement digest is canonicalized through
/// `StarkDigest`, so an aliased digest word (`>= BABY_BEAR_P`)
/// refuses with `NonCanonicalFieldEncoding` before hashing —
/// the same anti-aliasing rule as the v1 public inputs.
pub fn build_batch_public_inputs(
    network: LedgerNetwork,
    roots: &[[u8; 32]],
    statements: &[PrivateTransferStatement],
) -> Result<[u32; BATCH_PUBLIC_INPUTS_LEN], LedgerError> {
    if statements.is_empty() || statements.len() > MAX_BATCH_TRANSFERS {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    if roots.is_empty() || roots.len() > MAX_BATCH_ROOTS {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    for r in roots {
        StarkDigest::from_bytes(r)?;
    }
    for s in statements {
        StarkDigest::from_bytes(&s.merkle_root)?;
        StarkDigest::from_bytes(&s.nullifiers[0])?;
        StarkDigest::from_bytes(&s.nullifiers[1])?;
        StarkDigest::from_bytes(&s.new_commitments[0])?;
        StarkDigest::from_bytes(&s.new_commitments[1])?;
    }
    let digest = pi_batch_digest(network, roots, statements);
    let mut pi = [0u32; BATCH_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V2_0;
    pi[1] = PROTO_V2_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = (network.chain_id() >> 16) & 0xFFFF;
    pi[4] = network.chain_id() & 0xFFFF;
    pi[5] = statements.len() as u32;
    pi[6..22].copy_from_slice(&pi_batch_digest_limbs(&digest));
    Ok(pi)
}

fn f(v: u32) -> Val {
    Val::new(v)
}

/// Rows spanned by one input's segment inside a transfer
/// (`Range x4` + 24 permutations x 5 rows).
const INPUT_SEGMENT_ROWS: usize = 124;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BRole {
    Limbs { t: usize, note: u8 },
    SaltIn { t: usize, i: u8 },
    SaltOut { t: usize, j: u8 },
    Cm { t: usize, i: u8 },
}

fn b_role(row: &ScheduleRow) -> Option<BRole> {
    let t = row.transfer;
    if t == usize::MAX {
        return None;
    }
    match row.op {
        BatchOp::Range { note, .. } => Some(BRole::Limbs { t, note }),
        BatchOp::Pk(i) => Some(BRole::Limbs { t, note: i }),
        BatchOp::Note1In(i) => Some(BRole::SaltIn { t, i }),
        BatchOp::Note1Out(j) => Some(BRole::SaltOut { t, j }),
        BatchOp::Nf(i) => Some(BRole::Cm { t, i }),
        _ => None,
    }
}

fn a_role_sk(row: &ScheduleRow) -> Option<(usize, u8)> {
    let t = row.transfer;
    if t == usize::MAX {
        return None;
    }
    match row.op {
        BatchOp::Pk(i) | BatchOp::Note1In(i) | BatchOp::Note2In(i) | BatchOp::Nf(i) => {
            Some((t, i))
        }
        _ => None,
    }
}

/// Which input's dummy flag lives in `C_C[0]` on each row. The
/// flag is first *used* at the input's Note1 accumulator update
/// and last at its Merkle root check, which sits on the first
/// row of the following segment; the following input loads its
/// own flag one row later, so the spans below never overlap.
fn dummy_roles(n: usize, height: usize) -> Vec<Option<(usize, u8)>> {
    let mut roles = vec![None; height];
    for t in 0..n {
        for i in 0..2usize {
            let start = t * BATCH_ROWS_PER_TRANSFER + i * INPUT_SEGMENT_ROWS;
            let from = if start == 0 { 0 } else { start + 1 };
            let rootcheck = start + INPUT_SEGMENT_ROWS; // first row after the segment
            for r in from..=rootcheck.min(height - 1) {
                roles[r] = Some((t, i as u8));
            }
        }
    }
    roles
}

/// Signed per-limb delta contribution seeded into the
/// conservation accumulator, as canonical field words (negative
/// limbs as `p - limb`). Computed from the statement by both
/// sides when building the periodic columns.
fn delta_contrib_words(stmt: &PrivateTransferStatement) -> [u32; 4] {
    let be = split_u64_be(stmt.delta_amount);
    let mut out = [0u32; 4];
    for k in 0..4 {
        let limb = be[3 - k]; // LSB first
        out[k] = match stmt.mode {
            PrivateDeltaMode::Shield => limb,
            PrivateDeltaMode::Unshield => {
                if limb == 0 { 0 } else { BABY_BEAR_P - limb }
            }
            PrivateDeltaMode::Transfer => 0,
        };
    }
    out
}

/// Build the periodic columns for `(network, statements)`: the
/// entire row schedule plus the per-row statement lanes, as
/// public data (see module docs). Digest lanes are canonicalized
/// through `StarkDigest`, refusing aliased statement digests.
pub fn build_periodic_columns(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let n = statements.len();
    let height = batch_trace_height(n).ok_or(LedgerError::InvalidPrivateStatement)?;
    for stmt in statements {
        crate::public_inputs::validate_statement_shape(stmt)?;
    }
    let schedule = build_schedule(n);
    let dummies = dummy_roles(n, height);
    let mut cols = vec![vec![Val::ZERO; height]; NUM_PERIODIC];
    let chain = network.chain_id();
    for (r, row) in schedule.iter().enumerate() {
        let mut set = |idx: usize, v: u32| cols[idx][r] = f(v);
        set(P_NET, u32::from(network.tag_byte()));
        set(P_CHAIN_HI, (chain >> 16) & 0xFFFF);
        set(P_CHAIN_LO, chain & 0xFFFF);
        if row.op.is_perm() {
            set(P_PH0 + usize::from(row.phase), 1);
        }
        let prev = if r > 0 { Some(&schedule[r - 1]) } else { None };
        let next = schedule.get(r + 1);
        let is_check_root = matches!(
            prev,
            Some(p) if matches!(p.op, BatchOp::Merkle { level: 19, .. }) && p.phase == 4
        );
        if is_check_root {
            set(P_EV_CHECK_ROOT, 1);
        }
        if row.transfer != usize::MAX {
            let stmt = &statements[row.transfer];
            set(P_ASSET_HI, (stmt.asset >> 16) & 0xFFFF);
            set(P_ASSET_LO, stmt.asset & 0xFFFF);
            let dc = delta_contrib_words(stmt);
            for k in 0..4 {
                set(P_DCONTRIB + k, dc[k]);
            }
        }
        // The digest this row binds (contextual, 8 lanes).
        let stmt_digest: Option<[u8; 32]> = match row.op {
            BatchOp::Nf(i) if row.transfer != usize::MAX => {
                Some(statements[row.transfer].nullifiers[usize::from(i)])
            }
            BatchOp::Note2Out(j) if row.transfer != usize::MAX => {
                Some(statements[row.transfer].new_commitments[usize::from(j)])
            }
            BatchOp::Merkle { .. } if row.transfer != usize::MAX => {
                Some(statements[row.transfer].merkle_root)
            }
            _ if is_check_root => {
                let p = prev.expect("check root has a previous row");
                Some(statements[p.transfer].merkle_root)
            }
            _ => None,
        };
        if let Some(d) = stmt_digest {
            let words = StarkDigest::from_bytes(&d)?.0;
            for j in 0..8 {
                set(P_STMT8 + j, words[j]);
            }
        }
        if let BatchOp::Range { limb, .. } = row.op {
            set(P_RG + usize::from(limb), 1);
        }
        if row.phase == 4 {
            match row.op {
                BatchOp::Nf(_) | BatchOp::Note2Out(_) => set(P_EV_BIND_OUT, 1),
                BatchOp::Merkle { .. } => set(P_EV_LOAD_A_OUT, 1),
                _ => {}
            }
            if matches!(row.op, BatchOp::Note2Out(1)) {
                set(P_EV_CONS, 1);
            }
        }
        if row.transfer != usize::MAX && r % BATCH_ROWS_PER_TRANSFER == 0 {
            set(P_EV_SEED, 1);
        }
        // Next-op setup flags live on the setup (current) row.
        let mut nx_note1 = false;
        if let Some(nx) = next {
            if nx.op.is_perm() && nx.phase == 0 {
                match nx.op {
                    BatchOp::Pk(_) => set(P_NX_PK, 1),
                    BatchOp::Note1In(_) => {
                        set(P_NX_N1I, 1);
                        nx_note1 = true;
                    }
                    BatchOp::Note1Out(_) => {
                        set(P_NX_N1O, 1);
                        nx_note1 = true;
                    }
                    BatchOp::Note2In(_) | BatchOp::Note2Out(_) => set(P_NX_N2, 1),
                    BatchOp::Nf(_) => set(P_NX_NF, 1),
                    BatchOp::Merkle { level, .. } => {
                        set(P_NX_MERK, 1);
                        set(P_NX_MERK_LEVEL, u32::from(level));
                        if level == 0 {
                            set(P_NX_MERK_FIRST, 1);
                        }
                    }
                    BatchOp::Range { .. } | BatchOp::Pad => {}
                }
            }
            // Keep flags describe the transition r -> r+1.
            if nx.transfer != usize::MAX {
                if a_role_sk(row).is_some() && a_role_sk(row) == a_role_sk(nx) {
                    set(P_KEEP_A, 1);
                }
                if b_role(row).is_some() && b_role(row) == b_role(nx) {
                    set(P_KEEP_B, 1);
                }
                if dummies[r].is_some() && dummies[r] == dummies[r + 1] {
                    set(P_KEEP_DUMMY, 1);
                }
                let next_is_seed = nx.transfer != row.transfer;
                if row.transfer != usize::MAX && !nx_note1 && !next_is_seed {
                    set(P_KEEP_ACC, 1);
                }
            }
        }
    }
    Ok(cols)
}

/// Native 5-row segment generation for one Poseidon2 permutation:
/// returns the 120 Poseidon columns of each of the 5 rows and the
/// permutation output state. Must agree lane-for-lane with
/// [`crate::poseidon2::permute`]; the equality is unit-tested, and
/// the AIR eval below mirrors exactly the assertions these rows
/// are built to satisfy.
pub(crate) fn generate_perm_rows(input: &Poseidon2State) -> ([[Val; P_COLS]; 5], Poseidon2State) {
    let constants = round_constants();
    let mut rows = [[Val::ZERO; P_COLS]; 5];
    let ext = |state: &[Val; W]| -> [Val; W] {
        let mut s = *state;
        LinearLayers::external_linear_layer(&mut s);
        s
    };
    fn cube(x: Val) -> Val {
        x * x * x
    }
    let full_segment = |st: [Val; W],
                          rc_a: &[Val; W],
                          rc_b: &[Val; W],
                          row: &mut [Val; P_COLS]|
     -> [Val; W] {
        row[C_ST..C_ST + W].copy_from_slice(&st);
        let mut ap = [Val::ZERO; W];
        for j in 0..W {
            let x = st[j] + rc_a[j];
            let x3 = cube(x);
            row[C_AX3 + j] = x3;
            ap[j] = x3 * x3 * x;
            row[C_AP + j] = ap[j];
        }
        let mut mid = ap;
        LinearLayers::external_linear_layer(&mut mid);
        let mut out_pre = [Val::ZERO; W];
        for j in 0..W {
            let y = mid[j] + rc_b[j];
            let y3 = cube(y);
            let y6 = y3 * y3;
            row[C_BX3 + j] = y3;
            row[C_BX6 + j] = y6;
            out_pre[j] = y6 * y;
        }
        let mut out = out_pre;
        LinearLayers::external_linear_layer(&mut out);
        out
    };

    let mut cur = ext(input);
    let begin = constants.beginning_full_round_constants();
    let end = constants.ending_full_round_constants();
    cur = full_segment(cur, &begin[0], &begin[1], &mut rows[0]);
    cur = full_segment(cur, &begin[2], &begin[3], &mut rows[1]);
    // Partial segment: 21 rounds on lane 0.
    rows[2][C_ST..C_ST + W].copy_from_slice(&cur);
    for r in 0..PARTIAL {
        let inp = cur[0] + constants.partial_round_constants()[r];
        let x3 = cube(inp);
        let post = x3 * x3 * inp;
        rows[2][partial_x3_col(r)] = x3;
        rows[2][partial_post_col(r)] = post;
        cur[0] = post;
        LinearLayers::internal_linear_layer(&mut cur);
    }
    cur = full_segment(cur, &end[0], &end[1], &mut rows[3]);
    cur = full_segment(cur, &end[2], &end[3], &mut rows[4]);
    (rows, cur)
}

/// The narrow degree-4-max (`8` quotient chunks under `HidingFriPcs`)
/// `BatchTransferAir` (`MCPT` v2). Both prover and verifier construct
/// it from the public `(network, statements)` via [`BatchTransferAir::new`].
pub struct BatchTransferAir {
    pub constants: RoundConstants<BabyBear, W, HALF_FULL, PARTIAL>,
    pub periodic: Vec<Vec<Val>>,
}

impl BatchTransferAir {
    pub fn new(
        network: LedgerNetwork,
        statements: &[PrivateTransferStatement],
    ) -> Result<Self, LedgerError> {
        let periodic = build_periodic_columns(network, statements)?;
        Ok(Self {
            constants: round_constants(),
            periodic,
        })
    }
}

impl BaseAir<Val> for BatchTransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        BATCH_PUBLIC_INPUTS_LEN
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

/// Decompose a signed carry `c in {-2, -1, 0, 1, 2}` into four boolean
/// bits `(p0, p1, n0, n1)` such that `c = p0 + p1 - n0 - n1`.
pub(crate) fn encode_carry_bits(c: i64) -> Option<[u32; 4]> {
    match c {
        -2 => Some([0, 0, 1, 1]),
        -1 => Some([0, 0, 1, 0]),
        0 => Some([0, 0, 0, 0]),
        1 => Some([1, 0, 0, 0]),
        2 => Some([1, 1, 0, 0]),
        _ => None,
    }
}

/// Carry-bit column offsets on `P_EV_CONS == 1` (`Note2Out(1)` phase 4):
/// 3 carries x 4 bits = 12 lanes stored in `C_B[0..8]` and `C_C[2..6]`,
/// leaving `C_C[0]` (dummy) and `C_C[1]` (Merkle path bit) untouched.
pub(crate) const CARRY_BIT_COLS: [[usize; 4]; 3] = [
    [C_B, C_B + 1, C_B + 2, C_B + 3],
    [C_B + 4, C_B + 5, C_B + 6, C_B + 7],
    [C_C + 2, C_C + 3, C_C + 4, C_C + 5],
];

type E<AB> = <AB as AirBuilder>::Expr;

impl<AB: AirBuilder<F = Val>> Air<AB> for BatchTransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: [AB::Var; WIDTH] = {
            let s = main.current_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let next: [AB::Var; WIDTH] = {
            let s = main.next_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let pv: [E<AB>; NUM_PERIODIC] = {
            let s = builder.periodic_values();
            core::array::from_fn(|i| s[i].dup().into())
        };

        let k = |x: u32| -> E<AB> { E::<AB>::from_u32(x) };
        let v = |col: usize| -> E<AB> { local[col].dup().into() };
        let vn = |col: usize| -> E<AB> { next[col].dup().into() };
        let per = |col: usize| -> E<AB> { pv[col].clone() };

        // Bind first-row periodic network/chain constants to public inputs
        // (pi[2]=net, pi[3]=chain_hi, pi[4]=chain_lo). Public inputs are
        // also absorbed into the Fiat-Shamir transcript by Plonky3.
        let (pi_net, pi_chain_hi, pi_chain_lo): (E<AB>, E<AB>, E<AB>) = {
            let pubs = builder.public_values();
            (
                pubs[2].dup().into(),
                pubs[3].dup().into(),
                pubs[4].dup().into(),
            )
        };
        builder.when_first_row().assert_eq(per(P_NET), pi_net);
        builder.when_first_row().assert_eq(per(P_CHAIN_HI), pi_chain_hi);
        builder.when_first_row().assert_eq(per(P_CHAIN_LO), pi_chain_lo);

        let ph0 = per(P_PH0);
        let ph1 = per(P_PH1);
        let ph2 = per(P_PH2);
        let ph3 = per(P_PH3);
        let ph4 = per(P_PH4);

        // ------------------------------------------------------------------
        // 1. Full-round Poseidon2 segments (phases 0, 1, 3, 4) — combined
        //    linearly via one-hot phase flags so every S-box & chaining
        //    constraint stays strictly <= degree 4 (8 quotient chunks).
        // ------------------------------------------------------------------
        let is_full = ph0.clone() + ph1.clone() + ph3.clone() + ph4.clone();
        let is_full_chain = ph0.clone() + ph1.clone() + ph3.clone();

        let begin = self.constants.beginning_full_round_constants();
        let end = self.constants.ending_full_round_constants();

        let mut mid: [E<AB>; W] = core::array::from_fn(|j| v(C_AP + j));
        for j in 0..W {
            let rc_a = ph0.clone() * E::<AB>::from(begin[0][j])
                + ph1.clone() * E::<AB>::from(begin[2][j])
                + ph3.clone() * E::<AB>::from(end[0][j])
                + ph4.clone() * E::<AB>::from(end[2][j]);
            let x = v(C_ST + j) + rc_a;
            let x3 = v(C_AX3 + j);
            let ap = v(C_AP + j);
            // Degree: 1 + 3 = 4.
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
            // Degree: 1 + 3 = 4 and 1 + 2 = 3.
            builder.assert_zero(is_full.clone() * (y3.clone() - y.cube()));
            builder.assert_zero(is_full.clone() * (y6.clone() - y3.square()));
            // Degree 2 output before external linear layer.
            full_out[j] = y6 * y;
        }
        LinearLayers::external_linear_layer(&mut full_out);

        // Chain phases 0->1, 1->2, 3->4 (when_transition (1) * is_full_chain (1) * deg 2 = deg 4).
        for j in 0..W {
            let diff = vn(C_ST + j) - full_out[j].clone();
            builder
                .when_transition()
                .assert_zero(is_full_chain.clone() * diff);
        }

        // ------------------------------------------------------------------
        // 2. Partial-round Poseidon2 segment (phase 2, 21 internal rounds).
        // ------------------------------------------------------------------
        let mut p_cur: [E<AB>; W] = core::array::from_fn(|j| v(C_ST + j));
        let partial_rc = self.constants.partial_round_constants();
        for r in 0..PARTIAL {
            let inp = p_cur[0].clone() + E::<AB>::from(partial_rc[r]);
            let x3 = v(partial_x3_col(r));
            let post = v(partial_post_col(r));
            // Degree: 1 + 3 = 4.
            builder.assert_zero(ph2.clone() * (x3.clone() - inp.cube()));
            builder.assert_zero(ph2.clone() * (post.clone() - x3.square() * inp));
            p_cur[0] = post;
            LinearLayers::internal_linear_layer(&mut p_cur);
        }
        // Chain phase 2->3 (when_transition (1) * ph2 (1) * deg 1 = deg 3).
        for j in 0..W {
            let diff = vn(C_ST + j) - p_cur[j].clone();
            builder.when_transition().assert_zero(ph2.clone() * diff);
        }

        // ------------------------------------------------------------------
        // 3. Global booleanness for C_C[0] (dummy flag) & C_C[1] (Merkle bit).
        // ------------------------------------------------------------------
        let dummy = v(C_C);
        builder.assert_zero(dummy.clone() * (E::<AB>::ONE - dummy.clone()));
        let pb = v(C_C + 1);
        builder.assert_zero(pb.clone() * (E::<AB>::ONE - pb));

        // ------------------------------------------------------------------
        // 4. Register keep transitions across rows (degree 3).
        // ------------------------------------------------------------------
        let keep_a = per(P_KEEP_A);
        let keep_b = per(P_KEEP_B);
        let keep_dummy = per(P_KEEP_DUMMY);
        let keep_acc = per(P_KEEP_ACC);
        for j in 0..8 {
            builder
                .when_transition()
                .assert_zero(keep_a.clone() * (vn(C_A + j) - v(C_A + j)));
            builder
                .when_transition()
                .assert_zero(keep_b.clone() * (vn(C_B + j) - v(C_B + j)));
        }
        builder
            .when_transition()
            .assert_zero(keep_dummy * (vn(C_C) - dummy.clone()));
        for limb in 0..4 {
            builder
                .when_transition()
                .assert_zero(keep_acc.clone() * (vn(C_ACC + limb) - v(C_ACC + limb)));
        }

        // ------------------------------------------------------------------
        // 5. Amount-limb 16-bit range rows (bits stored in C_ST[0..16] since
        //    all Poseidon2 phase flags are 0 on Range rows).
        // ------------------------------------------------------------------
        let rg0 = per(P_RG);
        let rg1 = per(P_RG + 1);
        let rg2 = per(P_RG + 2);
        let rg3 = per(P_RG + 3);
        let is_range = rg0.clone() + rg1.clone() + rg2.clone() + rg3.clone();
        let mut bit_sum = E::<AB>::ZERO;
        for b in 0..16 {
            let bit = v(C_ST + b);
            // Degree: 1 + 2 = 3.
            builder.assert_zero(is_range.clone() * bit.clone() * (E::<AB>::ONE - bit.clone()));
            bit_sum += bit * k(1u32 << b);
        }
        // Degree: 1 + 1 = 2.
        builder.assert_zero(rg0 * (v(C_B) - bit_sum.clone()));
        builder.assert_zero(rg1 * (v(C_B + 1) - bit_sum.clone()));
        builder.assert_zero(rg2 * (v(C_B + 2) - bit_sum.clone()));
        builder.assert_zero(rg3 * (v(C_B + 3) - bit_sum));

        // ------------------------------------------------------------------
        // 6. Next-op sponge setup & accumulator updates (all <= degree 4).
        // ------------------------------------------------------------------
        let net = per(P_NET);
        let chain_hi = per(P_CHAIN_HI);
        let chain_lo = per(P_CHAIN_LO);
        let asset_hi = per(P_ASSET_HI);
        let asset_lo = per(P_ASSET_LO);

        let make_header = |op_tag: u32, absorb_meta: E<AB>| -> [E<AB>; 8] {
            [
                k(PROTO_0),
                k(PROTO_1),
                k(op_tag),
                net.clone(),
                chain_hi.clone(),
                chain_lo.clone(),
                absorb_meta,
                E::<AB>::ONE,
            ]
        };

        // 6a. Pk(i) setup: next_row.C_ST == ext( [next_row.C_A[0..8], 0..0, header(PK, 8)] ).
        let nx_pk = per(P_NX_PK);
        {
            let hdr = make_header(OP_TAG_PK, k(8));
            let mut st: [E<AB>; W] = core::array::from_fn(|j| {
                if j < 8 {
                    vn(C_A + j)
                } else if j < 16 {
                    E::<AB>::ZERO
                } else {
                    hdr[j - 16].clone()
                }
            });
            LinearLayers::external_linear_layer(&mut st);
            for j in 0..W {
                builder
                    .when_transition()
                    .assert_zero(nx_pk.clone() * (vn(C_ST + j) - st[j].clone()));
            }
        }

        // 6b. Note1In(i) setup (on Pk(i) phase 4):
        //     - absorbs asset, amount limbs BE (v(C_B+3..0)), pk_hash (full_out[0..8]),
        //       salt[0..2] (vn(C_B+0..2)), header(NOTE, 22).
        //     - enforces dummy input has zero amount (nx_n1i * dummy * limb == 0, deg 3).
        //     - adds input limbs into C_ACC[0..4] (deg 3).
        let nx_n1i = per(P_NX_N1I);
        {
            let hdr = make_header(OP_TAG_NOTE, k(22));
            let mut st: [E<AB>; W] = core::array::from_fn(|j| match j {
                0 => asset_hi.clone(),
                1 => asset_lo.clone(),
                2..=5 => v(C_B + (5 - j)),
                6..=13 => full_out[j - 6].clone(),
                14..=15 => vn(C_B + (j - 14)),
                _ => hdr[j - 16].clone(),
            });
            LinearLayers::external_linear_layer(&mut st);
            // Degree: when_transition (1) * nx_n1i (1) * deg 2 = 4.
            for j in 0..W {
                builder
                    .when_transition()
                    .assert_zero(nx_n1i.clone() * (vn(C_ST + j) - st[j].clone()));
            }
            for limb in 0..4 {
                // Dummy inputs carry zero value (deg 3).
                builder.assert_zero(nx_n1i.clone() * dummy.clone() * v(C_B + limb));
                // Accumulate +input_limb (deg 3).
                builder.when_transition().assert_zero(
                    nx_n1i.clone() * (vn(C_ACC + limb) - (v(C_ACC + limb) + v(C_B + limb))),
                );
            }
        }

        // 6c. Note1Out(j) setup (on Range{2+j, 3}):
        //     - absorbs asset, amount limbs BE (v(C_B+3..0)), pk_out (v(C_A+0..8)),
        //       salt[0..2] (vn(C_B+0..2)), header(NOTE, 22).
        //     - subtracts output limbs from C_ACC[0..4] (deg 3).
        let nx_n1o = per(P_NX_N1O);
        {
            let hdr = make_header(OP_TAG_NOTE, k(22));
            let mut st: [E<AB>; W] = core::array::from_fn(|j| match j {
                0 => asset_hi.clone(),
                1 => asset_lo.clone(),
                2..=5 => v(C_B + (5 - j)),
                6..=13 => v(C_A + (j - 6)),
                14..=15 => vn(C_B + (j - 14)),
                _ => hdr[j - 16].clone(),
            });
            LinearLayers::external_linear_layer(&mut st);
            // Degree: 1 + 1 + 1 = 3.
            for j in 0..W {
                builder
                    .when_transition()
                    .assert_zero(nx_n1o.clone() * (vn(C_ST + j) - st[j].clone()));
            }
            for limb in 0..4 {
                builder.when_transition().assert_zero(
                    nx_n1o.clone() * (vn(C_ACC + limb) - (v(C_ACC + limb) - v(C_B + limb))),
                );
            }
        }

        // 6d. Note2In / Note2Out setup (on Note1 phase 4):
        //     absorbs salt[2..8] (v(C_B+2..8)) into full_out[0..6], preserves full_out[6..24].
        let nx_n2 = per(P_NX_N2);
        {
            let mut st: [E<AB>; W] = core::array::from_fn(|j| {
                if j < 6 {
                    full_out[j].clone() + v(C_B + 2 + j)
                } else {
                    full_out[j].clone()
                }
            });
            LinearLayers::external_linear_layer(&mut st);
            // Degree: 1 + 1 + 2 = 4.
            for j in 0..W {
                builder
                    .when_transition()
                    .assert_zero(nx_n2.clone() * (vn(C_ST + j) - st[j].clone()));
            }
        }

        // 6e. Nf(i) setup (on Note2In(i) phase 4):
        //     - copies cm_in = full_out[0..8] into next_row.C_B[0..8] (deg 4)
        //     - sets next_row.C_ST = ext( [v(C_A[0..8]), vn(C_B[0..8]), header(NF, 16)] ) (deg 3)
        let nx_nf = per(P_NX_NF);
        {
            for j in 0..8 {
                builder
                    .when_transition()
                    .assert_zero(nx_nf.clone() * (vn(C_B + j) - full_out[j].clone()));
            }
            let hdr = make_header(OP_TAG_NULLIFIER, k(16));
            let mut st: [E<AB>; W] = core::array::from_fn(|j| {
                if j < 8 {
                    v(C_A + j)
                } else if j < 16 {
                    vn(C_B + (j - 8))
                } else {
                    hdr[j - 16].clone()
                }
            });
            LinearLayers::external_linear_layer(&mut st);
            for j in 0..W {
                builder
                    .when_transition()
                    .assert_zero(nx_nf.clone() * (vn(C_ST + j) - st[j].clone()));
            }
        }

        // 6f. Merkle(i, level) setup:
        //     - On level 0 (P_NX_MERK_FIRST == 1, on Nf(i) phase 4): copy cm_in from v(C_B)
        //       into next_row.C_A[0..8] (deg 3).
        //     - On level > 0 (on Merkle(i, level-1) phase 4): P_EV_LOAD_A_OUT copies full_out
        //       into next_row.C_A[0..8] (deg 4).
        //     - Thus on EVERY Merkle(i, level) phase 0, cur = vn(C_A), sib = vn(C_B), pb = vn(C_C+1).
        let nx_merk_first = per(P_NX_MERK_FIRST);
        for j in 0..8 {
            builder
                .when_transition()
                .assert_zero(nx_merk_first.clone() * (vn(C_A + j) - v(C_B + j)));
        }
        let ev_load_a_out = per(P_EV_LOAD_A_OUT);
        for j in 0..8 {
            builder
                .when_transition()
                .assert_zero(ev_load_a_out.clone() * (vn(C_A + j) - full_out[j].clone()));
        }

        let nx_merk = per(P_NX_MERK);
        {
            let pb_n = vn(C_C + 1);
            let one_minus_pb = E::<AB>::ONE - pb_n.clone();
            let meta = k(16u32 << 8) + per(P_NX_MERK_LEVEL);
            let hdr = make_header(OP_TAG_MERKLE_NODE, meta);
            let mut st: [E<AB>; W] = core::array::from_fn(|j| {
                if j < 8 {
                    pb_n.clone() * vn(C_B + j) + one_minus_pb.clone() * vn(C_A + j)
                } else if j < 16 {
                    let jj = j - 8;
                    pb_n.clone() * vn(C_A + jj) + one_minus_pb.clone() * vn(C_B + jj)
                } else {
                    hdr[j - 16].clone()
                }
            });
            LinearLayers::external_linear_layer(&mut st);
            // Degree: when_transition (1) * nx_merk (1) * deg 2 = 4.
            for j in 0..W {
                builder
                    .when_transition()
                    .assert_zero(nx_merk.clone() * (vn(C_ST + j) - st[j].clone()));
            }
        }

        // ------------------------------------------------------------------
        // 7. Output / nullifier / Merkle-root bindings (all <= degree 3).
        // ------------------------------------------------------------------
        let ev_bind_out = per(P_EV_BIND_OUT);
        let ev_check_root = per(P_EV_CHECK_ROOT);
        for j in 0..8 {
            let stmt_word = per(P_STMT8 + j);
            // Degree: 1 + 2 = 3.
            builder.assert_zero(ev_bind_out.clone() * (full_out[j].clone() - stmt_word.clone()));
            // Degree: 1 + 1 + 1 = 3.
            builder.assert_zero(
                ev_check_root.clone() * (E::<AB>::ONE - dummy.clone()) * (v(C_A + j) - stmt_word),
            );
        }

        // ------------------------------------------------------------------
        // 8. Per-transfer conservation seed & carry-ripple check (<= deg 3).
        // ------------------------------------------------------------------
        let ev_seed = per(P_EV_SEED);
        for limb in 0..4 {
            builder.assert_zero(ev_seed.clone() * (v(C_ACC + limb) - per(P_DCONTRIB + limb)));
        }

        let ev_cons = per(P_EV_CONS);
        let mut carries: [E<AB>; 3] = [E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO];
        for c_idx in 0..3 {
            let cols = CARRY_BIT_COLS[c_idx];
            let p0 = v(cols[0]);
            let p1 = v(cols[1]);
            let n0 = v(cols[2]);
            let n1 = v(cols[3]);
            for bit in [&p0, &p1, &n0, &n1] {
                // Degree: 1 + 2 = 3.
                builder.assert_zero(ev_cons.clone() * bit.clone() * (E::<AB>::ONE - bit.clone()));
            }
            carries[c_idx] = p0 + p1 - n0 - n1;
        }
        let radix = k(65_536);
        for limb in 0..4 {
            let c_in = if limb == 0 {
                E::<AB>::ZERO
            } else {
                carries[limb - 1].clone()
            };
            let c_out = if limb == 3 {
                E::<AB>::ZERO
            } else {
                carries[limb].clone()
            };
            // Degree: 1 + 1 = 2.
            builder.assert_zero(ev_cons.clone() * (v(C_ACC + limb) + c_in - radix.clone() * c_out));
        }
    }
}

fn limbs_lsb(amount: u64) -> [u32; 4] {
    core::array::from_fn(|k| ((amount >> (16 * k)) & 0xFFFF) as u32)
}

fn set_bank(row: &mut [Val], base: usize, d: &StarkDigest) {
    for j in 0..8 {
        row[base + j] = f(d.0[j]);
    }
}

/// Compute the 3 signed conservation carries `c_0, c_1, c_2 in {-2..=2}`
/// for one transfer; refuses any conservation mismatch or non-zero top carry.
pub(crate) fn compute_signed_carries(
    limbs: &[[u32; 4]; 4],
    mode: PrivateDeltaMode,
    delta_amount: u64,
) -> Result<[i64; 3], LedgerError> {
    let delta_limbs = limbs_lsb(delta_amount);
    let (sh, un) = match mode {
        PrivateDeltaMode::Shield => (1i64, 0i64),
        PrivateDeltaMode::Unshield => (0i64, 1i64),
        PrivateDeltaMode::Transfer => (0i64, 0i64),
    };
    let mut carries = [0i64; 3];
    let mut carry_in = 0i64;
    for k in 0..4 {
        let acc = i64::from(limbs[0][k])
            + i64::from(limbs[1][k])
            + sh * i64::from(delta_limbs[k])
            - i64::from(limbs[2][k])
            - i64::from(limbs[3][k])
            - un * i64::from(delta_limbs[k]);
        let total = acc + carry_in;
        if total % 65_536 != 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let c = total / 65_536;
        if !(-2..=2).contains(&c) {
            return Err(LedgerError::InvalidStarkProof);
        }
        if k == 3 && c != 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        if k < 3 {
            carries[k] = c;
        }
        carry_in = c;
    }
    Ok(carries)
}

/// Build the full `height x WIDTH` (`WIDTH = 148`) trace matrix for a batch
/// of `N` transfers (`1 <= N <= MAX_BATCH_TRANSFERS`). Callers validate each
/// `(statement, witness)` pair first.
pub(crate) fn build_batch_trace(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    witnesses: &[TransferWitness],
) -> Result<RowMajorMatrix<Val>, LedgerError> {
    let n = statements.len();
    if n == 0 || n > MAX_BATCH_TRANSFERS || witnesses.len() != n {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let height = batch_trace_height(n).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut values = vec![Val::ZERO; height * WIDTH];

    fn row_mut(vals: &mut [Val], r: usize) -> &mut [Val] {
        let off = r * WIDTH;
        &mut vals[off..off + WIDTH]
    }

    for t in 0..n {
        let stmt = &statements[t];
        let wit = &witnesses[t];
        let base = t * BATCH_ROWS_PER_TRANSFER;

        let amounts = [
            wit.inputs[0].amount,
            wit.inputs[1].amount,
            wit.outputs[0].amount,
            wit.outputs[1].amount,
        ];
        let limbs: [[u32; 4]; 4] = core::array::from_fn(|idx| limbs_lsb(amounts[idx]));
        let carries = compute_signed_carries(&limbs, stmt.mode, stmt.delta_amount)?;

        let mut acc: [Val; 4] = core::array::from_fn(|k| f(delta_contrib_words(stmt)[k]));
        let mut r = base;

        // Track dummy spans matching `dummy_roles(n, height)`:
        // input 0 dummy lives on `[base + (0 if base==0 else 1) ..= base + 124]`,
        // input 1 dummy lives on `[base + 125 ..= base + 248]`.
        let set_acc = |vals: &mut [Val], row_idx: usize, cur_acc: &[Val; 4]| {
            let row = row_mut(vals, row_idx);
            row[C_ACC..C_ACC + 4].copy_from_slice(cur_acc);
        };

        let write_perm = |vals: &mut [Val], start_r: usize, input: &Poseidon2State| -> Poseidon2State {
            let (perm_rows, out) = generate_perm_rows(input);
            for ph in 0..5 {
                let row = row_mut(vals, start_r + ph);
                row[0..P_COLS].copy_from_slice(&perm_rows[ph]);
            }
            out
        };

        // ---- Inputs i = 0, 1 ----
        for i in 0..2usize {
            let inp = &wit.inputs[i];
            let dummy_val = f(u32::from(inp.is_dummy));
            let seg_start = r;

            // 4 Range rows for input i's amount limbs.
            for limb in 0..4usize {
                let row = row_mut(&mut values, r);
                let val = limbs[i][limb];
                for b in 0..16 {
                    row[C_ST + b] = f((val >> b) & 1);
                }
                for k in 0..4 {
                    row[C_B + k] = f(limbs[i][k]);
                }
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
                r += 1;
            }

            // Pk(i): 5 rows.
            let mut pk_st = sponge_init(network, OP_TAG_PK, 8);
            absorb(&mut pk_st, &digest_lanes(&inp.secret_key));
            let pk_out = write_perm(&mut values, r, &pk_st);
            for ph in 0..5 {
                let row = row_mut(&mut values, r + ph);
                set_bank(row, C_A, &inp.secret_key);
                for k in 0..4 {
                    row[C_B + k] = f(limbs[i][k]);
                }
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
            }
            // Note1In(i) transition adds input i limbs into acc.
            for k in 0..4 {
                acc[k] += f(limbs[i][k]);
            }
            r += 5;

            // Note1In(i): 5 rows.
            let mut n1_st = sponge_init(network, OP_TAG_NOTE, 22);
            let mut n1_in = [Val::ZERO; 16];
            n1_in[0] = f((stmt.asset >> 16) & 0xFFFF);
            n1_in[1] = f(stmt.asset & 0xFFFF);
            for k in 0..4 {
                n1_in[2 + k] = f(limbs[i][3 - k]);
            }
            n1_in[6..14].copy_from_slice(&pk_out[0..8]);
            n1_in[14] = f(inp.salt.0[0]);
            n1_in[15] = f(inp.salt.0[1]);
            absorb(&mut n1_st, &n1_in);
            let mut n2_st = write_perm(&mut values, r, &n1_st);
            for ph in 0..5 {
                let row = row_mut(&mut values, r + ph);
                set_bank(row, C_A, &inp.secret_key);
                set_bank(row, C_B, &inp.salt);
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
            }
            r += 5;

            // Note2In(i): 5 rows.
            let salt_tail: [Val; 6] = core::array::from_fn(|k| f(inp.salt.0[2 + k]));
            absorb(&mut n2_st, &salt_tail);
            let cm_out = write_perm(&mut values, r, &n2_st);
            for ph in 0..5 {
                let row = row_mut(&mut values, r + ph);
                set_bank(row, C_A, &inp.secret_key);
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
            }
            r += 5;

            // Nf(i): 5 rows.
            let mut nf_st = sponge_init(network, OP_TAG_NULLIFIER, 16);
            let mut nf_in = [Val::ZERO; 16];
            nf_in[0..8].copy_from_slice(&digest_lanes(&inp.secret_key));
            nf_in[8..16].copy_from_slice(&cm_out[0..8]);
            absorb(&mut nf_st, &nf_in);
            let _nf_out = write_perm(&mut values, r, &nf_st);
            for ph in 0..5 {
                let row = row_mut(&mut values, r + ph);
                set_bank(row, C_A, &inp.secret_key);
                row[C_B..C_B + 8].copy_from_slice(&cm_out[0..8]);
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
            }
            r += 5;

            // Merkle(i, level = 0..20): 20 x 5 = 100 rows.
            let mut cur_node = [Val::ZERO; 8];
            cur_node.copy_from_slice(&cm_out[0..8]);
            for lvl in 0..NOTE_TREE_DEPTH {
                let pb = inp.path_bits[lvl];
                let sib = digest_lanes(&inp.siblings[lvl]);
                let meta = (16u32 << 8) | (lvl as u32);
                let mut m_st = sponge_init(network, OP_TAG_MERKLE_NODE, meta);
                let mut m_in = [Val::ZERO; 16];
                if pb {
                    m_in[0..8].copy_from_slice(&sib);
                    m_in[8..16].copy_from_slice(&cur_node);
                } else {
                    m_in[0..8].copy_from_slice(&cur_node);
                    m_in[8..16].copy_from_slice(&sib);
                }
                absorb(&mut m_st, &m_in);
                let m_out = write_perm(&mut values, r, &m_st);
                // Phase 0 holds cur_node in C_A, sib in C_B, pb in C_C[1].
                {
                    let row0 = row_mut(&mut values, r);
                    row0[C_A..C_A + 8].copy_from_slice(&cur_node);
                    row0[C_B..C_B + 8].copy_from_slice(&sib);
                    row0[C_C + 1] = f(u32::from(pb));
                }
                for ph in 0..5 {
                    set_acc(&mut values, r + ph, &acc);
                }
                cur_node.copy_from_slice(&m_out[0..8]);
                r += 5;
            }
            // Write final Merkle root into next row's C_A[0..8] for P_EV_CHECK_ROOT.
            {
                let root_row = row_mut(&mut values, r);
                root_row[C_A..C_A + 8].copy_from_slice(&cur_node);
            }
            // Fill dummy flag on the exact span `[from..=rootcheck]`.
            let from = if seg_start == 0 { 0 } else { seg_start + 1 };
            let rootcheck = seg_start + INPUT_SEGMENT_ROWS;
            debug_assert_eq!(r, rootcheck);
            for rr in from..=rootcheck {
                row_mut(&mut values, rr)[C_C] = dummy_val;
            }
        }

        // ---- Outputs j = 0, 1 ----
        for j in 0..2usize {
            let outp = &wit.outputs[j];
            let note_idx = 2 + j;

            // 4 Range rows for output j's amount limbs.
            for limb in 0..4usize {
                let row = row_mut(&mut values, r);
                let val = limbs[note_idx][limb];
                for b in 0..16 {
                    row[C_ST + b] = f((val >> b) & 1);
                }
                for k in 0..4 {
                    row[C_B + k] = f(limbs[note_idx][k]);
                }
                if limb == 3 {
                    // Setup row before Note1Out(j): place pk_out in C_A.
                    set_bank(row, C_A, &outp.pk_hash);
                }
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
                r += 1;
            }
            // Note1Out(j) transition subtracts output j limbs from acc.
            for k in 0..4 {
                acc[k] -= f(limbs[note_idx][k]);
            }

            // Note1Out(j): 5 rows.
            let mut n1_st = sponge_init(network, OP_TAG_NOTE, 22);
            let mut n1_in = [Val::ZERO; 16];
            n1_in[0] = f((stmt.asset >> 16) & 0xFFFF);
            n1_in[1] = f(stmt.asset & 0xFFFF);
            for k in 0..4 {
                n1_in[2 + k] = f(limbs[note_idx][3 - k]);
            }
            n1_in[6..14].copy_from_slice(&digest_lanes(&outp.pk_hash));
            n1_in[14] = f(outp.salt.0[0]);
            n1_in[15] = f(outp.salt.0[1]);
            absorb(&mut n1_st, &n1_in);
            let mut n2_st = write_perm(&mut values, r, &n1_st);
            for ph in 0..5 {
                let row = row_mut(&mut values, r + ph);
                set_bank(row, C_B, &outp.salt);
                row[C_ACC..C_ACC + 4].copy_from_slice(&acc);
            }
            r += 5;

            // Note2Out(j): 5 rows.
            let salt_tail: [Val; 6] = core::array::from_fn(|k| f(outp.salt.0[2 + k]));
            absorb(&mut n2_st, &salt_tail);
            let _cm_out = write_perm(&mut values, r, &n2_st);
            for ph in 0..5 {
                set_acc(&mut values, r + ph, &acc);
            }
            if j == 1 {
                // Final row of transfer t (Note2Out(1) phase 4, P_EV_CONS == 1):
                // write the 12 carry bits.
                let cons_row = row_mut(&mut values, r + 4);
                for c_idx in 0..3 {
                    let bits = encode_carry_bits(carries[c_idx])
                        .ok_or(LedgerError::InvalidStarkProof)?;
                    for b in 0..4 {
                        cons_row[CARRY_BIT_COLS[c_idx][b]] = f(bits[b]);
                    }
                }
            }
            r += 5;
        }
        debug_assert_eq!(r, base + BATCH_ROWS_PER_TRANSFER);
    }

    Ok(RowMajorMatrix::new(values, WIDTH))
}

#[cfg(test)]
mod segment_tests {
    use super::*;
    use crate::poseidon2::{digest_lanes, permute};
    use crate::witness::{keypair_from_seed, statement_for_witness, InputNoteWitness, NoteTree, OutputNoteWitness};
    use p3_air::symbolic::AirLayout;
    use p3_field::PrimeField32;
    use p3_uni_stark::get_log_num_quotient_chunks;

    #[test]
    fn five_row_segments_match_v1_permute() {
        for seed in [1u32, 7, 12345, 999_983] {
            let mut state: Poseidon2State = [Val::ZERO; 24];
            for (j, lane) in state.iter_mut().enumerate() {
                *lane = Val::new((seed.wrapping_mul(31).wrapping_add(j as u32 * 7919)) % BABY_BEAR_P);
            }
            let (rows, out) = generate_perm_rows(&state);
            assert_eq!(out, permute(&state), "5-row schedule must equal v1 permute");
            let _ = digest_lanes(&StarkDigest::zero());
            assert_eq!(out[0].as_canonical_u32(), permute(&state)[0].as_canonical_u32());
            let _ = rows;
        }
    }

    #[test]
    fn schedule_has_frozen_shape() {
        let sched = build_schedule(1);
        assert_eq!(sched.len(), 512);
        let used = sched.iter().take_while(|r| r.op != BatchOp::Pad).count();
        assert_eq!(used, 276);
        let perms = sched.iter().filter(|r| r.op.is_perm() && r.phase == 0).count();
        assert_eq!(perms, 52);
        let sched3 = build_schedule(3);
        assert_eq!(sched3.len(), 1024);
        assert_eq!(sched3[276].transfer, 1);
        assert_eq!(sched3[552].transfer, 2);
    }

    #[test]
    fn batch_air_quotient_chunks_pinned_at_8_and_constraints_hold_for_mixed_batch() {
        let net = LedgerNetwork::Signet;
        let (sk_a, pk_a) = keypair_from_seed(net, &[0x11; 32]);
        let (sk_b, pk_b) = keypair_from_seed(net, &[0x22; 32]);
        let acct_a = [0x02; 33];
        let acct_b = [0x03; 33];

        // Seed a 2-leaf note tree for snapshot-root Transfer and Unshield.
        let salt0 = StarkDigest([10, 20, 30, 40, 50, 60, 70, 80]);
        let salt1 = StarkDigest([11, 21, 31, 41, 51, 61, 71, 81]);
        let mut tree = NoteTree::new(net);
        let out_seed0 = OutputNoteWitness { amount: 100_000, pk_hash: pk_a, salt: salt0 };
        let out_seed1 = OutputNoteWitness { amount: 70_000, pk_hash: pk_b, salt: salt1 };
        let idx0 = tree.push(out_seed0.commitment(net, 31));
        let idx1 = tree.push(out_seed1.commitment(net, 31));
        let root = tree.root().to_bytes();
        let (pb0, sib0) = tree.path(idx0);
        let (pb1, sib1) = tree.path(idx1);

        // Tx 0: Shield 50_000
        let w0 = TransferWitness {
            inputs: [
                InputNoteWitness::dummy(StarkDigest([101; 8]), StarkDigest([102; 8])),
                InputNoteWitness::dummy(StarkDigest([103; 8]), StarkDigest([104; 8])),
            ],
            outputs: [
                OutputNoteWitness { amount: 49_999, pk_hash: pk_a, salt: StarkDigest([105; 8]) },
                OutputNoteWitness { amount: 1, pk_hash: pk_b, salt: StarkDigest([106; 8]) },
            ],
        };
        let s0 = statement_for_witness(
            net, 31, PrivateDeltaMode::Shield, 50_000, Some(acct_a), root, &w0,
        ).unwrap();

        // Tx 1: Private Transfer 100_000 -> 65_536 + 34_464 (exercises borrow/carry across limbs!)
        let w1 = TransferWitness {
            inputs: [
                InputNoteWitness {
                    is_dummy: false,
                    amount: 100_000,
                    secret_key: sk_a,
                    salt: salt0,
                    path_bits: pb0,
                    siblings: sib0,
                },
                InputNoteWitness::dummy(StarkDigest([201; 8]), StarkDigest([202; 8])),
            ],
            outputs: [
                OutputNoteWitness { amount: 65_536, pk_hash: pk_b, salt: StarkDigest([203; 8]) },
                OutputNoteWitness { amount: 34_464, pk_hash: pk_a, salt: StarkDigest([204; 8]) },
            ],
        };
        let s1 = statement_for_witness(
            net, 31, PrivateDeltaMode::Transfer, 0, None, root, &w1,
        ).unwrap();

        // Tx 2: Unshield 69_999 from 70_000 note (1 change)
        let w2 = TransferWitness {
            inputs: [
                InputNoteWitness {
                    is_dummy: false,
                    amount: 70_000,
                    secret_key: sk_b,
                    salt: salt1,
                    path_bits: pb1,
                    siblings: sib1,
                },
                InputNoteWitness::dummy(StarkDigest([301; 8]), StarkDigest([302; 8])),
            ],
            outputs: [
                OutputNoteWitness { amount: 1, pk_hash: pk_b, salt: StarkDigest([303; 8]) },
                OutputNoteWitness { amount: 0, pk_hash: pk_a, salt: StarkDigest([304; 8]) },
            ],
        };
        let s2 = statement_for_witness(
            net, 31, PrivateDeltaMode::Unshield, 69_999, Some(acct_b), root, &w2,
        ).unwrap();

        let stmts = vec![s0, s1, s2];
        let wits = vec![w0, w1, w2];
        let air = BatchTransferAir::new(net, &stmts).unwrap();

        // Pin quotient sizing under HidingFriPcs (is_zk = 1):
        // log_quotient_degree == 2 => 1 << (2 + 1) = 8 quotient chunks (4x smaller than v1's 32!).
        let layout = AirLayout {
            main_width: WIDTH,
            num_public_values: BATCH_PUBLIC_INPUTS_LEN,
            num_periodic_columns: NUM_PERIODIC,
            ..Default::default()
        };
        let log_q = get_log_num_quotient_chunks::<Val, _>(&air, layout, 1024, 1);
        assert_eq!(log_q, 2, "BatchTransferAir must stay <= degree 4 (log_q == 2 => 8 hiding quotient chunks)");

        let pi_u32 = build_batch_public_inputs(net, &[root], &stmts).unwrap();
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        let trace = build_batch_trace(net, &stmts, &wits).unwrap();
        p3_air::check_constraints(&air, &trace, &pi);

        // Algebraic soundness negative tests against raw trace mutations:
        // 1. Non-boolean bit (= 2) in a Range row must violate constraints.
        {
            let mut bad = trace.clone();
            bad.values[0 * WIDTH + C_ST] = Val::new(2);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "non-boolean Range bit must fail AIR constraints");
        }
        // 2. Forging conservation carry bit on Note2Out(1) phase 4 must violate constraints.
        {
            let mut bad = trace.clone();
            let cons_row = BATCH_ROWS_PER_TRANSFER - 1;
            bad.values[cons_row * WIDTH + CARRY_BIT_COLS[0][0]] = Val::ONE;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "forged conservation carry must fail AIR constraints");
        }
        // 3. Flipping dummy flag on a non-dummy input at rootcheck (row 276 + 124) without
        //    zeroing its amount must violate P_KEEP_DUMMY / dummy*amount constraints.
        {
            let mut bad = trace.clone();
            let rootcheck_row = BATCH_ROWS_PER_TRANSFER + INPUT_SEGMENT_ROWS;
            bad.values[rootcheck_row * WIDTH + C_C] = Val::ONE;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "forged dummy flag at rootcheck must fail AIR constraints");
        }
        // 4. Corrupting a Merkle sibling on a real input must fail AIR constraints.
        {
            let mut bad = trace.clone();
            // Transfer 1, input 0, Merkle level 0 phase 0 is at row 276 + 24.
            let merkle0_row = BATCH_ROWS_PER_TRANSFER + 24;
            bad.values[merkle0_row * WIDTH + C_B] += Val::ONE;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "corrupted Merkle sibling must fail AIR constraints");
        }
    }

    #[test]
    fn wave8a_batch_transfer_air_exhaustive_trace_mutation_audit() {
        let net = LedgerNetwork::Regtest;
        let (sk_a, pk_a) = keypair_from_seed(net, &[0x21; 32]);
        let (_sk_b, pk_b) = keypair_from_seed(net, &[0x32; 32]);
        let acct_a = [0x02; 33];
        let acct_b = [0x03; 33];

        let salt0 = StarkDigest([10, 20, 30, 40, 50, 60, 70, 80]);
        let mut tree = NoteTree::new(net);
        // 0x1_0000_0005 forces multi-limb borrow/carry across limbs 0..2!
        let seed_note = OutputNoteWitness {
            amount: 0x0001_0000_0005,
            pk_hash: pk_a,
            salt: salt0,
        };
        let idx0 = tree.push(seed_note.commitment(net, 1));
        let root = tree.root().to_bytes();
        let (pb0, sib0) = tree.path(idx0);

        // Tx 0: Shield 500
        let w0 = TransferWitness {
            inputs: [
                InputNoteWitness::dummy(StarkDigest([101; 8]), StarkDigest([102; 8])),
                InputNoteWitness::dummy(StarkDigest([103; 8]), StarkDigest([104; 8])),
            ],
            outputs: [
                OutputNoteWitness { amount: 500, pk_hash: pk_a, salt: StarkDigest([105; 8]) },
                OutputNoteWitness { amount: 0, pk_hash: pk_b, salt: StarkDigest([106; 8]) },
            ],
        };
        let s0 = statement_for_witness(
            net, 1, PrivateDeltaMode::Shield, 500, Some(acct_a), root, &w0,
        )
        .unwrap();

        // Tx 1: Real Transfer + Unshield with multi-limb borrow (0x1_0000_0005 -> 0xFFFF_FFFF + 2 + unshield 4)
        let w1 = TransferWitness {
            inputs: [
                InputNoteWitness {
                    is_dummy: false,
                    amount: 0x0001_0000_0005,
                    secret_key: sk_a,
                    salt: salt0,
                    path_bits: pb0,
                    siblings: sib0,
                },
                InputNoteWitness::dummy(StarkDigest([201; 8]), StarkDigest([202; 8])),
            ],
            outputs: [
                OutputNoteWitness { amount: 0x0000_FFFF_FFFF, pk_hash: pk_b, salt: StarkDigest([203; 8]) },
                OutputNoteWitness { amount: 2, pk_hash: pk_a, salt: StarkDigest([204; 8]) },
            ],
        };
        let s1 = statement_for_witness(
            net, 1, PrivateDeltaMode::Unshield, 4, Some(acct_b), root, &w1,
        )
        .unwrap();

        // 0. Invalid statement shape (Transfer with non-zero delta) must fail closed in build_periodic_columns.
        let mut bad_stmt = s0.clone();
        bad_stmt.mode = PrivateDeltaMode::Transfer;
        bad_stmt.delta_amount = 1;
        bad_stmt.bound_account = None;
        assert!(build_periodic_columns(net, &[bad_stmt]).is_err());

        let stmts = [s0, s1];
        let wits = [w0, w1];
        let air = BatchTransferAir::new(net, &stmts).unwrap();
        let pi_u32 = build_batch_public_inputs(net, &[root], &stmts).unwrap();
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        let trace = build_batch_trace(net, &stmts, &wits).unwrap();
        p3_air::check_constraints(&air, &trace, &pi);

        let assert_mutation_rejected = |label: &str, mutator: &dyn Fn(&mut RowMajorMatrix<Val>)| {
            let mut bad = trace.clone();
            mutator(&mut bad);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "UNDER-CONSTRAINED AIR CELL FOUND: {label}");
        };

        let t1 = BATCH_ROWS_PER_TRANSFER;
        let cons_row = t1 + BATCH_ROWS_PER_TRANSFER - 1;

        // 1. Poseidon2 5-row engine: full-round S-box, partial rounds, and inter-phase chaining.
        assert_mutation_rejected("Poseidon2 phase 0 C_AX3[0]", &|m| m.values[(t1 + 4) * WIDTH + C_AX3] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 0 C_AP[0]", &|m| m.values[(t1 + 4) * WIDTH + C_AP] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 1 C_BX3[0]", &|m| m.values[(t1 + 5) * WIDTH + C_BX3] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 1 C_BX6[0]", &|m| m.values[(t1 + 5) * WIDTH + C_BX6] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 2 partial_x3[0]", &|m| m.values[(t1 + 6) * WIDTH + partial_x3_col(0)] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 2 partial_x3[10]", &|m| m.values[(t1 + 6) * WIDTH + partial_x3_col(10)] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 2 partial_post[20]", &|m| m.values[(t1 + 6) * WIDTH + partial_post_col(20)] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 3 C_ST[0] inter-phase chain", &|m| m.values[(t1 + 7) * WIDTH + C_ST] += Val::ONE);
        assert_mutation_rejected("Poseidon2 phase 4 C_ST[0] inter-phase chain", &|m| m.values[(t1 + 8) * WIDTH + C_ST] += Val::ONE);

        // 2. Range decomposition & limb P_KEEP_B continuity.
        assert_mutation_rejected("Range bit = p - 1", &|m| m.values[t1 * WIDTH + C_ST] = Val::new(BABY_BEAR_P - 1));
        assert_mutation_rejected("P_KEEP_B input limb swap at Pk phase 4", &|m| m.values[(t1 + 8) * WIDTH + C_B] += Val::ONE);
        assert_mutation_rejected("P_KEEP_B output limb swap at Range{2,3}", &|m| m.values[(t1 + 251) * WIDTH + C_B] += Val::ONE);

        // 3. Key & nullifier P_KEEP_A / cm_in continuity.
        assert_mutation_rejected("P_KEEP_A sk swap at Note2In phase 4", &|m| m.values[(t1 + 18) * WIDTH + C_A] += Val::ONE);
        assert_mutation_rejected("cm_in swap at Nf phase 0", &|m| m.values[(t1 + 19) * WIDTH + C_B] += Val::ONE);
        assert_mutation_rejected("cm_in swap at Nf phase 4", &|m| m.values[(t1 + 23) * WIDTH + C_B] += Val::ONE);

        // 4. Dummy flag booleanity, continuity, & valued-dummy rejection across t=0 and t=1.
        assert_mutation_rejected("dummy = 2 non-boolean on t1", &|m| m.values[(t1 + 8) * WIDTH + C_C] = Val::new(2));
        assert_mutation_rejected("dummy = 1 across entire real input span", &|m| {
            for r in (t1 + 1)..=(t1 + INPUT_SEGMENT_ROWS) {
                m.values[r * WIDTH + C_C] = Val::ONE;
            }
        });
        assert_mutation_rejected("t0 dummy flag tampered to 0 at rootcheck", &|m| {
            m.values[INPUT_SEGMENT_ROWS * WIDTH + C_C] = Val::ZERO;
        });

        // 5. Merkle path bit booleanity, flip, & intermediate level state.
        assert_mutation_rejected("Merkle pb = 2 at lvl 0", &|m| m.values[(t1 + 24) * WIDTH + C_C + 1] = Val::new(2));
        assert_mutation_rejected("Merkle pb flipped at lvl 10", &|m| {
            let row = t1 + 24 + 10 * 5;
            let cur = m.values[row * WIDTH + C_C + 1];
            m.values[row * WIDTH + C_C + 1] = Val::ONE - cur;
        });
        assert_mutation_rejected("Merkle C_A tampered at lvl 10", &|m| m.values[(t1 + 24 + 10 * 5) * WIDTH + C_A] += Val::ONE);
        assert_mutation_rejected("Merkle rootcheck C_A tampered", &|m| m.values[(t1 + INPUT_SEGMENT_ROWS) * WIDTH + C_A] += Val::ONE);

        // 6. Conservation accumulator, carry bits, & output pk binding.
        assert_mutation_rejected("P_EV_SEED C_ACC[0] tampered on t0", &|m| m.values[0 * WIDTH + C_ACC] += Val::ONE);
        assert_mutation_rejected("P_EV_SEED C_ACC[0] tampered on t1", &|m| m.values[t1 * WIDTH + C_ACC] += Val::ONE);
        assert_mutation_rejected("P_KEEP_ACC tampered mid-transfer", &|m| m.values[(t1 + 50) * WIDTH + C_ACC] += Val::ONE);
        assert_mutation_rejected("CARRY_BIT non-boolean = 2", &|m| m.values[cons_row * WIDTH + CARRY_BIT_COLS[0][0]] = Val::new(2));
        assert_mutation_rejected("Forged carry + C_ACC wrap attempt", &|m| {
            m.values[cons_row * WIDTH + CARRY_BIT_COLS[0][0]] = Val::ONE;
            m.values[cons_row * WIDTH + C_ACC] += Val::new(1 << 16);
        });
        assert_mutation_rejected("P_EV_BIND_OUT pk_out tampered at Range{2,3}", &|m| m.values[(t1 + 251) * WIDTH + C_A] += Val::ONE);
    }
}
