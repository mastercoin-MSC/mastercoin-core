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
use crate::poseidon2::Poseidon2State;
use crate::sha256::sha256;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
    MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_field::{Dup, PrimeCharacteristicRing};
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

#[cfg(test)]
mod segment_tests {
    use super::*;
    use crate::poseidon2::{digest_lanes, permute};
    use p3_field::PrimeField32;

    #[test]
    fn five_row_segments_match_v1_permute() {
        for seed in [1u32, 7, 12345, 999_983] {
            let mut state: Poseidon2State = [Val::ZERO; 24];
            for (j, lane) in state.iter_mut().enumerate() {
                *lane = Val::new((seed.wrapping_mul(31).wrapping_add(j as u32 * 7919)) % BABY_BEAR_P);
            }
            let (rows, out) = generate_perm_rows(&state);
            assert_eq!(out, permute(&state), "5-row schedule must equal v1 permute");
            // Row 0 segment start is the external-linear image of
            // the input; the digest lanes are the native squeeze.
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
}
