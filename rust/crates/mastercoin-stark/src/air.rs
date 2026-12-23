//! The unified 2-in/2-out private-transfer AIR on Plonky3
//! (spec §2). One Poseidon2 permutation per trace row over
//! `TRACE_HEIGHT` rows (spec §2.2 trace geometry): rows
//! `0..24` / `24..48` run each input's pk, note (x2), nullifier,
//! and 20-step Merkle fold; rows `48..52` build the two output
//! commitments; rows `52..68` range-check the sixteen amount
//! limbs; the rest is padding. Side columns carry the witness
//! values that must agree across rows (keys, salts, limbs,
//! carries) pinned by transition equality, and a 7-bit step
//! counter whose bit-products select the per-row bindings.
//!
//! The Poseidon2 round evaluation mirrors `p3-poseidon2-air`
//! (MIT OR Apache-2.0) over its public column type and round
//! constants, because in 0.8.0 that crate only exposes the
//! permutation as a standalone AIR, not as an embeddable eval.

use core::borrow::Borrow;

use crate::params::{OP_TAG_MERKLE_NODE, OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BabyBear, GenericPoseidon2LinearLayersBabyBear, BABYBEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    BABYBEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, BABYBEAR_POSEIDON2_RC_24_INTERNAL,
    BABYBEAR_S_BOX_DEGREE,
};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::{num_cols, FullRound, PartialRound, Poseidon2Cols, RoundConstants, SBox};

pub const W: usize = 24;
pub const SBOX_DEGREE: u64 = BABYBEAR_S_BOX_DEGREE;
pub const SBOX_REGISTERS: usize = 1;
pub const HALF_FULL: usize = 4;
pub const PARTIAL: usize = 21;
pub type LinearLayers = GenericPoseidon2LinearLayersBabyBear;
pub type Cols<T> = Poseidon2Cols<T, W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;
pub const P_COLS: usize = num_cols::<W, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>();

pub fn round_constants() -> RoundConstants<BabyBear, W, HALF_FULL, PARTIAL> {
    RoundConstants::new(
        BABYBEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        BABYBEAR_POSEIDON2_RC_24_INTERNAL,
        BABYBEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

// Side-column offsets (all after the Poseidon2 columns).
pub const C_STEP: usize = P_COLS;
pub const C_BITS: usize = C_STEP + 1; // [7]
pub const C_DUMMY: usize = C_BITS + 7; // [2]
pub const C_LIMBS: usize = C_DUMMY + 2; // [16] notes 0..4 x limbs LSB-first
pub const C_CARRY: usize = C_LIMBS + 16; // [3]
pub const C_PKIN: usize = C_CARRY + 3; // [16]
pub const C_CMIN: usize = C_PKIN + 16; // [16]
pub const C_SK: usize = C_CMIN + 16; // [16]
pub const C_SALTIN: usize = C_SK + 16; // [16]
pub const C_PKOUT: usize = C_SALTIN + 16; // [16]
pub const C_SALTOUT: usize = C_PKOUT + 16; // [16]
pub const C_PB: usize = C_SALTOUT + 16;
pub const C_SIB: usize = C_PB + 1; // [8]
pub const C_CUR: usize = C_SIB + 8; // [8]
pub const C_RBITS: usize = C_CUR + 8; // [16]
pub const WIDTH: usize = C_RBITS + 16;

/// First constant-across-rows side column and first per-row one.
pub const CONST_START: usize = C_DUMMY;
pub const CONST_END: usize = C_PB;

// Schedule rows.
pub const fn in_base(i: usize) -> usize {
    24 * i
}
pub const fn out_base(j: usize) -> usize {
    48 + 2 * j
}
pub const RANGE_BASE: usize = 52;

pub struct TransferAir {
    pub constants: RoundConstants<BabyBear, W, HALF_FULL, PARTIAL>,
}

impl TransferAir {
    pub fn new() -> Self {
        TransferAir { constants: round_constants() }
    }
}

impl Default for TransferAir {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        crate::params::PUBLIC_INPUTS_LEN
    }
}

fn eval_sbox<AB: AirBuilder>(
    sbox: &SBox<AB::Var, SBOX_DEGREE, SBOX_REGISTERS>,
    x: &mut AB::Expr,
    builder: &mut AB,
) {
    // (7, 1) chain, as in p3-poseidon2-air.
    let committed_x3: AB::Expr = sbox.0[0].into();
    builder.assert_eq(committed_x3.clone(), x.cube());
    *x = committed_x3.square() * x.clone();
}

fn eval_full_round<AB: AirBuilder>(
    state: &mut [AB::Expr; W],
    round: &FullRound<AB::Var, W, SBOX_DEGREE, SBOX_REGISTERS>,
    rc: &[AB::F; W],
    builder: &mut AB,
) where
    AB::F: PrimeCharacteristicRing,
{
    for i in 0..W {
        state[i] += rc[i].dup();
        eval_sbox(&round.sbox[i], &mut state[i], builder);
    }
    LinearLayers::external_linear_layer(state);
    for i in 0..W {
        builder.assert_eq(state[i].clone(), round.post[i]);
        state[i] = round.post[i].into();
    }
}

fn eval_partial_round<AB: AirBuilder>(
    state: &mut [AB::Expr; W],
    round: &PartialRound<AB::Var, SBOX_DEGREE, SBOX_REGISTERS>,
    rc: &AB::F,
    builder: &mut AB,
) where
    AB::F: PrimeCharacteristicRing,
{
    state[0] += rc.dup();
    eval_sbox(&round.sbox, &mut state[0], builder);
    builder.assert_eq(state[0].clone(), round.post_sbox);
    state[0] = round.post_sbox.into();
    LinearLayers::internal_linear_layer(state);
}

fn eval_poseidon<AB: AirBuilder<F = BabyBear>>(
    air: &TransferAir,
    builder: &mut AB,
    local: &Cols<AB::Var>,
) {
    let mut state: [AB::Expr; W] = local.inputs.map(|x| x.into());
    LinearLayers::external_linear_layer(&mut state);
    for r in 0..HALF_FULL {
        eval_full_round(
            &mut state,
            &local.beginning_full_rounds[r],
            &air.constants.beginning_full_round_constants()[r],
            builder,
        );
    }
    for r in 0..PARTIAL {
        eval_partial_round(
            &mut state,
            &local.partial_rounds[r],
            &air.constants.partial_round_constants()[r],
            builder,
        );
    }
    for r in 0..HALF_FULL {
        eval_full_round(
            &mut state,
            &local.ending_full_rounds[r],
            &air.constants.ending_full_round_constants()[r],
            builder,
        );
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

fn sel<AB: AirBuilder>(bits: &[E<AB>], row: usize) -> E<AB> {
    let mut acc = E::<AB>::ONE;
    for k in 0..7 {
        acc *= if (row >> k) & 1 == 1 {
            bits[k].clone()
        } else {
            E::<AB>::ONE - bits[k].clone()
        };
    }
    acc
}

fn bind<AB: AirBuilder>(builder: &mut AB, s: E<AB>, diff: E<AB>) {
    builder.assert_zero(s * diff);
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        // Copy public values and both rows out first: public_values()
        // and main() borrow the builder immutably, while the
        // Poseidon2 eval and every assert below need it mutably.
        let pi_owned: Vec<AB::PublicVar> = builder.public_values().to_vec();
        let pi: &[AB::PublicVar] = &pi_owned;
        let (local_owned, next_owned): (Vec<AB::Var>, Vec<AB::Var>) = {
            let main = builder.main();
            (main.current_slice().to_vec(), main.next_slice().to_vec())
        };
        let local: &[AB::Var] = &local_owned;
        let next: &[AB::Var] = &next_owned;
        let cols: &Cols<AB::Var> = local[..P_COLS].borrow();
        let cols_n: &Cols<AB::Var> = next[..P_COLS].borrow();
        eval_poseidon(self, builder, cols);

        let v = |i: usize| -> E<AB> { local[i].into() };
        let vn = |i: usize| -> E<AB> { next[i].into() };
        let p = |i: usize| -> E<AB> { pi[i].into() };
        let k = |x: u32| -> E<AB> { E::<AB>::from(BabyBear::new(x)) };
        let inp = |j: usize| -> E<AB> { cols.inputs[j].into() };
        let inp_n = |j: usize| -> E<AB> { cols_n.inputs[j].into() };
        let out = |j: usize| -> E<AB> { cols.ending_full_rounds[HALF_FULL - 1].post[j].into() };
        let step = v(C_STEP);
        let bits: [E<AB>; 7] = core::array::from_fn(|i| v(C_BITS + i));

        // Step counter: bits boolean, step = sum bit<<k, +1 per row.
        let mut recomposed = E::<AB>::ZERO;
        for i in 0..7 {
            builder.assert_zero(bits[i].clone() * (bits[i].clone() - E::<AB>::ONE));
            recomposed += bits[i].clone() * k(1u32 << i);
        }
        builder.assert_eq(step.clone(), recomposed);
        builder.when_first_row().assert_eq(step.clone(), E::<AB>::ZERO);
        builder
            .when_transition()
            .assert_eq(vn(C_STEP), step.clone() + E::<AB>::ONE);
        // Trace-height pin (Gemini red-team B-2, PR #757 Round 9):
        // first row step == 0, every transition adds exactly 1, and
        // the last row must be step == TRACE_HEIGHT - 1 (127), so
        // the trace height is algebraically forced to exactly 128
        // inside the AIR. A truncated trace (e.g. 64 rows, whose
        // last step is 63) is unsatisfiable no matter what PCS
        // parameters the prover uses; without this row the height
        // rested on a HidingFriPcs hiding-budget coincidence.
        builder
            .when_last_row()
            .assert_eq(step.clone(), k((crate::params::TRACE_HEIGHT - 1) as u32));

        // Constant side columns never change between rows.
        for c in CONST_START..CONST_END {
            builder.when_transition().assert_eq(vn(c), v(c));
        }
        // Per-row Booleans.
        builder.assert_zero(v(C_PB) * (v(C_PB) - E::<AB>::ONE));
        for j in 0..16 {
            builder.assert_zero(v(C_RBITS + j) * (v(C_RBITS + j) - E::<AB>::ONE));
        }
        for i in 0..2 {
            builder.assert_zero(v(C_DUMMY + i) * (v(C_DUMMY + i) - E::<AB>::ONE));
        }

        // Protocol magic in the publics.
        builder.assert_eq(p(0), k(crate::params::PROTO_0));
        builder.assert_eq(p(1), k(crate::params::PROTO_1));

        let header = |builder: &mut AB, s: E<AB>, op: u32, meta: E<AB>| {
            bind(builder, s.clone(), inp(16) - p(0));
            bind(builder, s.clone(), inp(17) - p(1));
            bind(builder, s.clone(), inp(18) - k(op));
            bind(builder, s.clone(), inp(19) - p(2));
            bind(builder, s.clone(), inp(20) - p(3));
            bind(builder, s.clone(), inp(21) - p(4));
            bind(builder, s.clone(), inp(22) - meta);
            bind(builder, s, inp(23) - E::<AB>::ONE);
        };

        for i in 0..2 {
            let b = in_base(i);
            // pk row: inputs = sk || 0^8, out[0..8] = pk_hash_i.
            let s = sel::<AB>(&bits, b);
            header(builder, s.clone(), OP_TAG_PK, k(8));
            for j in 0..8 {
                bind(builder, s.clone(), inp(j) - v(C_SK + 8 * i + j));
                bind(builder, s.clone(), inp(8 + j));
                bind(builder, s.clone(), out(j) - v(C_PKIN + 8 * i + j));
            }
            // note perm 1: rate block 0 of H_note.
            let s = sel::<AB>(&bits, b + 1);
            header(builder, s.clone(), OP_TAG_NOTE, k(22));
            bind(builder, s.clone(), inp(0) - p(5));
            bind(builder, s.clone(), inp(1) - p(6));
            for kk in 0..4 {
                bind(builder, s.clone(), inp(2 + kk) - v(C_LIMBS + 4 * i + (3 - kk)));
            }
            for j in 0..8 {
                bind(builder, s.clone(), inp(6 + j) - v(C_PKIN + 8 * i + j));
            }
            bind(builder, s.clone(), inp(14) - v(C_SALTIN + 8 * i));
            bind(builder, s.clone(), inp(15) - v(C_SALTIN + 8 * i + 1));
            // note perm 2 output is cm_i; its inputs bind by transition.
            let s2 = sel::<AB>(&bits, b + 2);
            for j in 0..8 {
                bind(builder, s2.clone(), out(j) - v(C_CMIN + 8 * i + j));
            }
            // Transition note1 -> note2: absorb salt[2..8] into lanes 0..6.
            let st = sel::<AB>(&bits, b + 1);
            for j in 0..6 {
                let diff = inp_n(j) - (out(j) + vn(C_SALTIN + 8 * i + 2 + j));
                builder.when_transition().assert_zero(st.clone() * diff);
            }
            for j in 6..24 {
                let diff = inp_n(j) - out(j);
                builder.when_transition().assert_zero(st.clone() * diff);
            }
            // nullifier row: inputs = sk || cm, out = public nf_i.
            let s = sel::<AB>(&bits, b + 3);
            header(builder, s.clone(), OP_TAG_NULLIFIER, k(16));
            for j in 0..8 {
                bind(builder, s.clone(), inp(j) - v(C_SK + 8 * i + j));
                bind(builder, s.clone(), inp(8 + j) - v(C_CMIN + 8 * i + j));
                bind(builder, s.clone(), out(j) - p(37 + 8 * i + j));
            }
            // Merkle fold rows.
            for lvl in 0..20usize {
                let s = sel::<AB>(&bits, b + 4 + lvl);
                header(
                    builder,
                    s.clone(),
                    OP_TAG_MERKLE_NODE,
                    k(4096) + (step.clone() - k((b + 4) as u32)),
                );
                if lvl == 0 {
                    for j in 0..8 {
                        bind(builder, s.clone(), v(C_CUR + j) - v(C_CMIN + 8 * i + j));
                    }
                }
                for j in 0..8 {
                    let left = v(C_PB) * v(C_SIB + j)
                        + (E::<AB>::ONE - v(C_PB)) * v(C_CUR + j);
                    let right = v(C_PB) * v(C_CUR + j)
                        + (E::<AB>::ONE - v(C_PB)) * v(C_SIB + j);
                    bind(builder, s.clone(), inp(j) - left);
                    bind(builder, s.clone(), inp(8 + j) - right);
                }
                if lvl == 19 {
                    for j in 0..8 {
                        bind(
                            builder,
                            s.clone() * (E::<AB>::ONE - v(C_DUMMY + i)),
                            out(j) - p(29 + j),
                        );
                    }
                } else {
                    // Next row's CUR is this row's output.
                    for j in 0..8 {
                        let diff = vn(C_CUR + j) - out(j);
                        builder.when_transition().assert_zero(s.clone() * diff);
                    }
                }
            }
        }

        for jn in 0..2 {
            let b = out_base(jn);
            let note = 2 + jn;
            let s = sel::<AB>(&bits, b);
            header(builder, s.clone(), OP_TAG_NOTE, k(22));
            bind(builder, s.clone(), inp(0) - p(5));
            bind(builder, s.clone(), inp(1) - p(6));
            for kk in 0..4 {
                bind(builder, s.clone(), inp(2 + kk) - v(C_LIMBS + 4 * note + (3 - kk)));
            }
            for j in 0..8 {
                bind(builder, s.clone(), inp(6 + j) - v(C_PKOUT + 8 * jn + j));
            }
            bind(builder, s.clone(), inp(14) - v(C_SALTOUT + 8 * jn));
            bind(builder, s.clone(), inp(15) - v(C_SALTOUT + 8 * jn + 1));
            let st = s.clone();
            for j in 0..6 {
                let diff = inp_n(j) - (out(j) + vn(C_SALTOUT + 8 * jn + 2 + j));
                builder.when_transition().assert_zero(st.clone() * diff);
            }
            for j in 6..24 {
                let diff = inp_n(j) - out(j);
                builder.when_transition().assert_zero(st.clone() * diff);
            }
            let s2 = sel::<AB>(&bits, b + 1);
            for j in 0..8 {
                bind(builder, s2.clone(), out(j) - p(53 + 8 * jn + j));
            }
        }

        // Dummy inputs carry no value (§2.2.1).
        for i in 0..2 {
            for kk in 0..4 {
                builder.assert_zero(v(C_DUMMY + i) * v(C_LIMBS + 4 * i + kk));
            }
        }

        // Amount limb range checks: limb == sum of 16 bits (§1.1).
        for n in 0..4 {
            for kk in 0..4 {
                let s = sel::<AB>(&bits, RANGE_BASE + 4 * n + kk);
                let mut sum = E::<AB>::ZERO;
                for j in 0..16 {
                    sum += v(C_RBITS + j) * k(1u32 << j);
                }
                bind(builder, s, v(C_LIMBS + 4 * n + kk) - sum);
            }
        }

        // §2.1 mode shape, pinned algebraically (Gemini
        // red-team B-3, PR #757): mode itself must be one of
        // {0, 1, 2} — without this the `is_shield`/`is_unshield`
        // indicators below take values outside {0, 1} for a
        // raw prover who sets `p(7)` freely — and in `Transfer`
        // mode the delta limbs and every account-binding limb
        // must be zero. Otherwise `p(12..29)` would be bound
        // only through the Fiat-Shamir transcript, which stops
        // post-hoc substitution on an existing proof but never
        // stopped a prover from proving a `Transfer` carrying
        // a bound account, or any mode carrying a delta the
        // conservation block multiplies by zero. The
        // inequalities of §2.1 (`Shield`/`Unshield` delta > 0,
        // bound account present, `nf_0 != nf_1`,
        // `cm_0 != cm_1`, `cm_j != EMPTY_LEAF`) are not
        // polynomial identities; `verify_stark_proof` enforces
        // them in `validate_statement_shape` before Plonky3
        // runs, and the statement-shape attack tests prove a
        // proof honestly generated for each invalid statement
        // is refused there.
        let mode: E<AB> = p(7);
        builder.assert_zero(
            mode.clone() * (mode.clone() - E::<AB>::ONE) * (mode.clone() - k(2)),
        );
        // (mode-1)(mode-2)/2 is 1 exactly at mode == 0 on the
        // now-enforced domain {0, 1, 2} (1006632961 = inv2).
        let is_transfer =
            (mode.clone() - E::<AB>::ONE) * (mode.clone() - k(2)) * k(1006632961);
        for kk in 0..4 {
            builder.assert_zero(is_transfer.clone() * p(8 + kk));
        }
        for j in 0..17 {
            builder.assert_zero(is_transfer.clone() * p(12 + j));
        }

        // Carry-ripple conservation (§2.2.5), signed carries in
        // {-2, -1, 0, 1, 2}, top carry forced 0.
        let is_shield = mode.clone() * (k(2) - mode.clone());
        let is_unshield = mode.clone() * (mode - E::<AB>::ONE) * k(1006632961);
        let mut carry_in = E::<AB>::ZERO;
        for kk in 0..4 {
            let delta = p(11 - kk);
            let carry_out: E<AB> = if kk < 3 { v(C_CARRY + kk) } else { E::<AB>::ZERO };
            let lhs = v(C_LIMBS + kk)
                + v(C_LIMBS + 4 + kk)
                + is_shield.clone() * delta.clone()
                + carry_in;
            let rhs = v(C_LIMBS + 8 + kk)
                + v(C_LIMBS + 12 + kk)
                + is_unshield.clone() * delta
                + carry_out.clone() * k(65536);
            builder.assert_eq(lhs, rhs);
            if kk < 3 {
                // Signed carries in {-2, -1, 0, 1, 2} (spec §2.2.5,
                // Antony approval t794s2755, 9:15 AM ET 22 Dec 2026;
                // matches balance.rs): c(c-1)(c+1)(c-2)(c+2) == 0.
                // Negative carries are field elements p-1 and p-2.
                // Degree 5, still below the AIR's degree-9 maximum
                // (degree-7 row selectors times degree-2 bindings),
                // so the quotient chunk count is unchanged.
                let c = v(C_CARRY + kk);
                builder.assert_zero(
                    c.clone()
                        * (c.clone() - E::<AB>::ONE)
                        * (c.clone() + E::<AB>::ONE)
                        * (c.clone() - k(2))
                        * (c + k(2)),
                );
            }
            carry_in = carry_out;
        }
    }
}
