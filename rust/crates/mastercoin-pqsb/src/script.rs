//! Witness-script and P2SH-P2WSH wrapper construction.
//!
//! This module holds two schedules. Schedule v0 (sub-job 2) is
//! documented first below; the published section 6.4 pool schedule
//! (`build_schedule64_witness_script`) follows it in this file,
//! with its own layout/budget/provenance notes at its definition.
//!
//! ## What sub-job 2 builds here â€” and what it does not claim
//!
//! The published PQSB-segwit script (2,526 B, exactly 201 counted ops)
//! reaches N=105/h=8 inside relay policy via a pool-of-commitments
//! stack schedule with witness-supplied depths and c=3 multi-position
//! pins. Schedule v0 (below) is not that script and must never be
//! described as it; it is retained for the prototype path.
//!
//! What this module builds instead is an original *prototype schedule
//! v0* of our own design, small enough to be obviously correct:
//!
//! * The witness supplies one 32-byte opening per position.
//! * For each position the script HASH160s the top opening and checks
//!   set membership against every pool commitment with an
//!   OVER/EQUAL/BOOLOR accumulation, then VERIFYs the accumulator.
//! * One OP_CODESEPARATOR terminates each position block, giving the
//!   h+1 chained scriptCode suffixes the BIP 143 digest chain in
//!   `sighash.rs` is defined over (the separator is a no-op in
//!   execution; the real construction's paired CHECKSIGs are where it
//!   would bite on-chain).
//! * A trailing OP_1 leaves exactly one true item (BIP 141 cleanstack).
//!
//! Costs: 3 counted ops per commitment per position. At prototype
//! parameters (N=16, h=3) that is 156 counted ops in a ~1.2 kB script â€”
//! inside standard P2WSH policy. At published parameters (105, 8) it
//! is 2,552 counted ops, far outside policy, and the builder *refuses*
//! rather than emitting a nonstandard script while claiming the
//! published profile. The distance relation itself (catch, distinct
//! indices, t bounds, mu audit) is enforced in this prototype by the
//! off-chain verifier mirror; on-chain, schedule v0 enforces pool
//! membership of the openings only. The published schedule below
//! (with Sigma openings in `sigma.rs`) is what closes that gap.
//! Schedule v0 must never be described as the published script.

use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::script::p2sh_script_pubkey;

use crate::error::PqsbError;
use crate::params::{PqsbParams, PuzzleParams};

/// One pool commitment: HASH160 of the opening.
pub type Commitment = [u8; 20];
/// SHA256(opening): the tag a multi-position pin checks via RIPEMD160.
pub type Tag = [u8; 32];

pub const OP_0: u8 = 0x00;
pub const OP_1: u8 = 0x51;
pub const OP_3: u8 = 0x53;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_VERIFY: u8 = 0x69;
pub const OP_NIP: u8 = 0x77;
pub const OP_OVER: u8 = 0x78;
pub const OP_PICK: u8 = 0x79;
pub const OP_ROLL: u8 = 0x7a;
pub const OP_SIZE: u8 = 0x82;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_ABS: u8 = 0x90;
pub const OP_ADD: u8 = 0x93;
pub const OP_SUB: u8 = 0x94;
pub const OP_CODESEPARATOR: u8 = 0xab;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
pub const OP_RIPEMD160: u8 = 0xa6;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_BOOLOR: u8 = 0x9b;

/// Standard P2WSH relay-policy ceilings (Bitcoin Core policy, not
/// consensus): script size, counted ops, witness stack elements, and
/// per-element size for the *spend* to be relayed by default nodes.
pub const MAX_STANDARD_WITNESS_SCRIPT_SIZE: usize = 3_600;
pub const MAX_OPS_PER_SCRIPT: usize = 201;
pub const MAX_STANDARD_WITNESS_STACK_ITEMS: usize = 100;
pub const MAX_STANDARD_WITNESS_ITEM_SIZE: usize = 80;

/// The commitment pool that the witness script checks membership
/// against, in pool order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentPool {
    pub commitments: Vec<Commitment>,
}

impl CommitmentPool {
    /// Bound-checked construction at the published pool size
    /// (checklist item 8): the pool size is a construction constant,
    /// not a count trusted from input bytes.
    pub fn new(commitments: Vec<Commitment>) -> Result<Self, PqsbError> {
        if commitments.len() != crate::params::POOL_SIZE_N {
            return Err(PqsbError::InvalidParams(format!(
                "commitment pool must hold exactly {} entries, got {}",
                crate::params::POOL_SIZE_N,
                commitments.len()
            )));
        }
        Self::validate_entries(&commitments)?;
        Ok(Self { commitments })
    }

    /// Pool for arbitrary (prototype) parameters. Same entry hygiene;
    /// size is checked against the caller's `PuzzleParams` by the
    /// builders/verifier instead of the published constant.
    pub fn new_sized(commitments: Vec<Commitment>, expected: usize) -> Result<Self, PqsbError> {
        if commitments.len() != expected {
            return Err(PqsbError::InvalidParams(format!(
                "commitment pool must hold exactly {expected} entries, got {}",
                commitments.len()
            )));
        }
        Self::validate_entries(&commitments)?;
        Ok(Self { commitments })
    }

    fn validate_entries(commitments: &[Commitment]) -> Result<(), PqsbError> {
        if commitments.iter().any(|c| c.iter().all(|&b| b == 0)) {
            return Err(PqsbError::InvalidParams(
                "all-zero commitment in pool (empty-script class); refusing".into(),
            ));
        }
        for i in 0..commitments.len() {
            if commitments[..i].contains(&commitments[i]) {
                return Err(PqsbError::InvalidParams(format!(
                    "duplicate commitment at pool index {i}"
                )));
            }
        }
        Ok(())
    }

    /// Index of the commitment equal to HASH160(opening), if present.
    pub fn index_of_opening(&self, opening: &[u8]) -> Option<usize> {
        let h = hash160(opening);
        self.commitments.iter().position(|c| *c == h)
    }
}

/// Counted-op total of a schedule-v0 script for `positions` blocks
/// over `pool_size` commitments, using the same rule as
/// [`count_ops`]: HASH160 + VERIFY + NIP per block plus
/// OVER/EQUAL/BOOLOR per commitment. OP_0, pushes, OP_1, and
/// OP_CODESEPARATOR: OP_CODESEPARATOR *is* > OP_16 and therefore
/// counts under Bitcoin Core's GetOpCount â€” it is included below.
pub fn prototype_script_ops(pool_size: usize, positions: usize) -> usize {
    // per block: HASH160, NIP, VERIFY, CODESEPARATOR = 4, plus 3*N
    positions * (4 + 3 * pool_size)
}

/// Builds a prototype schedule-v0 witness script (see module docs).
///
/// Refuses (with `ScriptPolicy`) if the result would exceed standard
/// P2WSH relay policy â€” which is precisely what happens at the
/// published 105/8 parameters, by design of this honest accounting.
pub fn build_prototype_witness_script(
    pool: &CommitmentPool,
    puzzle: &PuzzleParams,
) -> Result<Vec<u8>, PqsbError> {
    if pool.commitments.len() != puzzle.pool_size {
        return Err(PqsbError::InvalidParams(format!(
            "pool holds {} commitments but parameters require {}",
            pool.commitments.len(),
            puzzle.pool_size
        )));
    }
    let ops = prototype_script_ops(puzzle.pool_size, puzzle.positions);
    // Exact serialized size: per block HASH160(1) + OP_0(1) +
    // N * (OVER 1 + push20 21 + EQUAL 1 + BOOLOR 1) + NIP(1) +
    // VERIFY(1) + CODESEPARATOR(1); plus trailing OP_1(1).
    let size = puzzle.positions * (5 + puzzle.pool_size * 24) + 1;
    if ops > MAX_OPS_PER_SCRIPT {
        return Err(PqsbError::ScriptPolicy(format!(
            "schedule-v0 script would need {ops} counted ops > {MAX_OPS_PER_SCRIPT} policy at N={} h={} (and {size} bytes); the published pool-depth schedule is required at this size and is not implemented here",
            puzzle.pool_size, puzzle.positions
        )));
    }
    if size > MAX_STANDARD_WITNESS_SCRIPT_SIZE {
        return Err(PqsbError::ScriptPolicy(format!(
            "schedule-v0 script would be {size} bytes > {MAX_STANDARD_WITNESS_SCRIPT_SIZE} policy at N={} h={}",
            puzzle.pool_size, puzzle.positions
        )));
    }
    if puzzle.positions > MAX_STANDARD_WITNESS_STACK_ITEMS {
        return Err(PqsbError::ScriptPolicy(format!(
            "witness would need {} opening items > {MAX_STANDARD_WITNESS_STACK_ITEMS} policy",
            puzzle.positions
        )));
    }

    let mut script = Vec::with_capacity(size);
    for _ in 0..puzzle.positions {
        // Consume the top opening: hash it, membership-test the hash
        // against the whole pool with an OR accumulator held above
        // the hash ([.., hash, acc] invariant), drop the hash, and
        // VERIFY the accumulator.
        script.push(OP_HASH160);
        script.push(OP_0);
        for c in &pool.commitments {
            script.push(OP_OVER);
            script.push(20);
            script.extend_from_slice(c);
            script.push(OP_EQUAL);
            script.push(OP_BOOLOR);
        }
        script.push(OP_NIP);
        script.push(OP_VERIFY);
        script.push(OP_CODESEPARATOR);
    }
    script.push(OP_1);
    debug_assert_eq!(script.len(), size);
    debug_assert_eq!(count_ops(&script), Some(ops));
    Ok(script)
}

/// Builds the witness script for a validated published-parameter
/// lock: the section 6.4 pool schedule (below) at the profile's
/// published exact lengths. `ordinary_pubkey` is the lock's ordinary
/// compressed ECDSA key for the final co-signature check. (This
/// previously delegated to schedule v0 and refused with a computed
/// `ScriptPolicy` fact; the schedule below is what closes that gap.)
pub fn build_witness_script(
    params: &PqsbParams,
    pool: &CommitmentPool,
    ordinary_pubkey: &[u8; 33],
) -> Result<Vec<u8>, PqsbError> {
    build_schedule64_witness_script(
        pool,
        ordinary_pubkey,
        &crate::sigma::d_lengths_for_profile(params.profile),
    )
}

// ---------------------------------------------------------------------
// Published section 6.4 stack schedule (N=105, h=8, c=3)
// ---------------------------------------------------------------------
//
// Layout and budgets are the published ones (Delving Bitcoin topic
// 3228, "Script resources and standardness"; paper sections 5.2/7.2
// and Appendix D for the block patterns):
//
//   105 commitment pushes            2,205 B    0 ops
//   8 selections + 3 pins              119 B   65 ops  (pins 8+8+9)
//   47 OP_2DROP                         47 B   47 ops
//   8 ECDSA distance blocks            120 B   88 ops  (11 each)
//   ordinary pubkey + OP_CHECKSIG       35 B    1 op
//   total                             2,526 B  201 ops
//
// The script pushes the 105 commitments as a stack pool over the 44
// witness items. A selection copies its witness number `w_l` (= the
// pool depth `j_l`) with a fixed-depth OP_PICK, removes that pool
// commitment with a variable OP_ROLL, and checks it against
// HASH160(Sigma_l) fetched by a fixed-depth OP_PICK (Sigma stays on
// the stack for its ECDSA block). Position 8 instead rolls its own
// number up, consuming it. Each pin fires after the positions it
// binds (pin 1 after position 2, pin 2 after position 4, pin 3
// after position 7): it rolls the bound positions' numbers up
// (consuming them), joins them with OP_SUB/OP_ADD/OP_ABS into the
// pin depth `p1 = j2-j1+51`, `p2 = |j4-j3|`, `p3 = j5+j6-j7`,
// removes that pool commitment with a variable OP_ROLL, and checks
// it against RIPEMD160(tag). 47 OP_2DROPs then clear the remaining
// 94 commitments, eight ECDSA blocks run the four CHECKSIGVERIFYs
// per position across one OP_CODESEPARATOR each (with OP_SIZE
// pinning |T_l| = D_l), and a final ordinary OP_CHECKSIG closes.
//
// The fixed fetch depths are not transcribed from anywhere: the
// builder runs a symbolic stack simulation over the layout above
// and emits, for each fetch, the target item's actual depth at that
// point. Every emitted depth must keep its push at 2 bytes
// (depth <= 127) or the builder refuses with the computed totals,
// rather than emitting an off-budget script.

/// One slot of the 44-item schedule witness, in bottom-to-top order.
/// Position/pin numbers are 1-based (`T(1)` is position 1's short
/// signature). The prover fills slots from this one definition so
/// builder, prover, and mirror cannot disagree on the layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessSlot {
    /// Ordinary co-signature (deepest item).
    SigOrd,
    /// Pin `k`'s 32-byte tag (k = 1, 2, 3).
    Tag(u8),
    /// Position `l`'s short signature `T = (r, t)`.
    T(u8),
    /// Position `l`'s ephemeral key `A`.
    A(u8),
    /// Position `l`'s Sigma opening.
    Sigma(u8),
    /// Position `l`'s ephemeral key `B`.
    B(u8),
    /// Position `l`'s witness number (pool depth `j_l`).
    W(u8),
}

/// The witness layout, bottom to top: the ordinary signature, then
/// position groups 8 down to 2 (each `T, A, Sigma, B, w`), then the
/// three tags (tag 3 deepest, tag 1 on top), then group 1 -- so the
/// first ECDSA block finds `B_1` on top once the pool is cleared,
/// and every fixed fetch stays within a 2-byte push.
pub fn schedule64_witness_layout() -> Vec<WitnessSlot> {
    let mut layout = vec![WitnessSlot::SigOrd];
    for l in (2..=8u8).rev() {
        layout.extend([
            WitnessSlot::T(l),
            WitnessSlot::A(l),
            WitnessSlot::Sigma(l),
            WitnessSlot::B(l),
            WitnessSlot::W(l),
        ]);
    }
    layout.extend([WitnessSlot::Tag(3), WitnessSlot::Tag(2), WitnessSlot::Tag(1)]);
    layout.extend([
        WitnessSlot::T(1),
        WitnessSlot::A(1),
        WitnessSlot::Sigma(1),
        WitnessSlot::B(1),
        WitnessSlot::W(1),
    ]);
    layout
}

/// Minimal Script-number push of a non-negative depth/length value:
/// OP_0..OP_16 for 0..=16, else a length-prefixed little-endian
/// sign-magnitude payload.
pub fn push_script_num(out: &mut Vec<u8>, v: usize) {
    match v {
        0 => out.push(OP_0),
        1..=16 => out.push(0x50 + v as u8),
        _ => {
            let mut payload = Vec::new();
            let mut n = v;
            while n > 0 {
                payload.push((n & 0xff) as u8);
                n >>= 8;
            }
            if payload.last().unwrap() & 0x80 != 0 {
                payload.push(0);
            }
            debug_assert!(payload.len() <= 75);
            out.push(payload.len() as u8);
            out.extend_from_slice(&payload);
        }
    }
}

/// Symbolic stack item for the builder's depth simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimItem {
    Witness(WitnessSlot),
    /// A script-pushed commitment (the pool); identity is its entry.
    Pool(usize),
    /// A transient value produced/consumed within a block.
    Temp,
}

struct ScheduleBuilder {
    script: Vec<u8>,
    stack: Vec<SimItem>,
    max_fixed_depth: usize,
}

impl ScheduleBuilder {
    fn depth_of(&self, item: SimItem) -> usize {
        let pos = self
            .stack
            .iter()
            .rposition(|&i| i == item)
            .expect("simulation lost a stack item");
        self.stack.len() - 1 - pos
    }

    fn op(&mut self, op: u8) {
        self.script.push(op);
    }

    /// `<depth> OP_PICK`: copy `item` to the top.
    fn pick(&mut self, item: SimItem) {
        let d = self.depth_of(item);
        self.max_fixed_depth = self.max_fixed_depth.max(d);
        push_script_num(&mut self.script, d);
        self.op(OP_PICK);
        self.stack.push(item);
    }

    /// `<depth> OP_ROLL`: move `item` to the top, consuming it.
    fn roll(&mut self, item: SimItem) {
        let d = self.depth_of(item);
        self.max_fixed_depth = self.max_fixed_depth.max(d);
        push_script_num(&mut self.script, d);
        self.op(OP_ROLL);
        let pos = self.stack.iter().rposition(|&i| i == item).unwrap();
        self.stack.remove(pos);
        self.stack.push(item);
    }

    /// Variable OP_ROLL: the top item is the depth (a witness
    /// number or a joined pin depth); *some* pool commitment moves
    /// to the top. Which one is witness-dependent and irrelevant to
    /// every later fixed depth, so the simulation removes the top
    /// pool placeholder.
    fn variable_roll(&mut self) {
        self.op(OP_ROLL);
        let n = self.stack.pop().expect("depth item on top");
        debug_assert!(matches!(n, SimItem::Temp | SimItem::Witness(WitnessSlot::W(_))));
        let pos = self
            .stack
            .iter()
            .rposition(|i| matches!(i, SimItem::Pool(_)))
            .expect("pool item present");
        let entry = self.stack.remove(pos);
        self.stack.push(entry);
    }

    fn pop_expect_pool_top(&mut self) {
        // After a variable roll the removed commitment is on top.
        debug_assert!(matches!(self.stack.last(), Some(SimItem::Pool(_))));
    }

    fn selection(&mut self, l: u8) {
        if l == 8 {
            // Position 8 consumes its own number.
            self.roll(SimItem::Witness(WitnessSlot::W(8)));
        } else {
            self.pick(SimItem::Witness(WitnessSlot::W(l)));
            // Model the copy as a temp (the original stays for pins).
            let top = self.stack.last_mut().unwrap();
            *top = SimItem::Temp;
        }
        self.variable_roll();
        self.pop_expect_pool_top();
        self.pick(SimItem::Witness(WitnessSlot::Sigma(l)));
        self.op(OP_HASH160);
        *self.stack.last_mut().unwrap() = SimItem::Temp;
        self.op(OP_EQUALVERIFY);
        self.stack.pop(); // hash
        self.stack.pop(); // commitment
    }

    fn pin(&mut self, k: u8) {
        match k {
            1 => {
                // p1 = j2 - j1 + 51: stack [w2, w1], SUB, <51> ADD.
                self.roll(SimItem::Witness(WitnessSlot::W(2)));
                self.roll(SimItem::Witness(WitnessSlot::W(1)));
                self.op(OP_SUB);
                self.stack.pop();
                *self.stack.last_mut().unwrap() = SimItem::Temp;
                push_script_num(&mut self.script, 51);
                self.op(OP_ADD);
            }
            2 => {
                // p2 = |j4 - j3|
                self.roll(SimItem::Witness(WitnessSlot::W(4)));
                self.roll(SimItem::Witness(WitnessSlot::W(3)));
                self.op(OP_SUB);
                self.stack.pop();
                *self.stack.last_mut().unwrap() = SimItem::Temp;
                self.op(OP_ABS);
            }
            _ => {
                // p3 = j5 + j6 - j7: stack [w5, w6, w7], SUB, ADD.
                self.roll(SimItem::Witness(WitnessSlot::W(5)));
                self.roll(SimItem::Witness(WitnessSlot::W(6)));
                self.roll(SimItem::Witness(WitnessSlot::W(7)));
                self.op(OP_SUB);
                self.stack.pop();
                *self.stack.last_mut().unwrap() = SimItem::Temp;
                self.op(OP_ADD);
                self.stack.pop();
                *self.stack.last_mut().unwrap() = SimItem::Temp;
            }
        }
        self.variable_roll();
        self.pop_expect_pool_top();
        self.roll(SimItem::Witness(WitnessSlot::Tag(k)));
        self.op(OP_RIPEMD160);
        *self.stack.last_mut().unwrap() = SimItem::Temp;
        self.op(OP_EQUALVERIFY);
        self.stack.pop(); // ripemd160(tag)
        self.stack.pop(); // commitment
    }

    fn ecdsa_block(&mut self, l: u8, d: u8) {
        // Stack (top first): B, Sigma, A, T. The 11-op published block:
        //   OVER 3 PICK CHECKSIGVERIFY      Sigma under A at za
        //   3 PICK SIZE <D> EQUALVERIFY     |T| = D exactly
        //   OVER CHECKSIGVERIFY             T under B at za
        //   CODESEPARATOR
        //   CHECKSIGVERIFY                  Sigma under B at zb
        //   CHECKSIGVERIFY                  T under A at zb
        debug_assert_eq!(self.stack.last(), Some(&SimItem::Witness(WitnessSlot::B(l))));
        self.op(OP_OVER);
        self.stack.push(SimItem::Witness(WitnessSlot::Sigma(l)));
        self.op(OP_3);
        self.stack.push(SimItem::Temp);
        self.op(OP_PICK);
        self.stack.pop(); // 3
        self.stack.push(SimItem::Witness(WitnessSlot::A(l)));
        self.op(OP_CHECKSIGVERIFY);
        self.stack.pop(); // A copy
        self.stack.pop(); // Sigma copy
        self.op(OP_3);
        self.stack.push(SimItem::Temp);
        self.op(OP_PICK);
        self.stack.pop(); // 3
        self.stack.push(SimItem::Witness(WitnessSlot::T(l)));
        self.op(OP_SIZE);
        self.stack.push(SimItem::Temp);
        push_script_num(&mut self.script, d as usize);
        self.stack.push(SimItem::Temp);
        self.op(OP_EQUALVERIFY);
        self.stack.pop(); // D
        self.stack.pop(); // size
        self.op(OP_OVER);
        self.stack.push(SimItem::Witness(WitnessSlot::B(l)));
        self.op(OP_CHECKSIGVERIFY);
        self.stack.pop(); // B copy
        self.stack.pop(); // T copy
        self.op(OP_CODESEPARATOR);
        self.op(OP_CHECKSIGVERIFY);
        let b = self.stack.pop();
        let s = self.stack.pop();
        debug_assert_eq!(b, Some(SimItem::Witness(WitnessSlot::B(l))));
        debug_assert_eq!(s, Some(SimItem::Witness(WitnessSlot::Sigma(l))));
        self.op(OP_CHECKSIGVERIFY);
        let a = self.stack.pop();
        let t = self.stack.pop();
        debug_assert_eq!(a, Some(SimItem::Witness(WitnessSlot::A(l))));
        debug_assert_eq!(t, Some(SimItem::Witness(WitnessSlot::T(l))));
    }
}

/// Builds the published section 6.4 witness script at N=105/h=8
/// from Sigma commitments (see the schedule notes above). Refuses
/// with `ScriptPolicy` if the simulated script would leave the
/// published 2,526-byte / 201-op budget (e.g. a fixed depth needing
/// a 3-byte push), so an off-budget script is never emitted quietly.
pub fn build_schedule64_witness_script(
    pool: &CommitmentPool,
    ordinary_pubkey: &[u8; 33],
    d_lengths: &[u8; crate::params::POSITIONS_H],
) -> Result<Vec<u8>, PqsbError> {
    use crate::params::{PINS_C, POOL_SIZE_N, POSITIONS_H};
    if pool.commitments.len() != POOL_SIZE_N {
        return Err(PqsbError::InvalidParams(format!(
            "schedule pool must hold exactly {POOL_SIZE_N} commitments, got {}",
            pool.commitments.len()
        )));
    }
    mastercoin_tx::crypto::validate_compressed_pubkey(ordinary_pubkey)
        .map_err(|e| PqsbError::InvalidParams(format!("ordinary pubkey: {e}")))?;
    for (i, &d) in d_lengths.iter().enumerate() {
        if !(30..=72).contains(&d) {
            return Err(PqsbError::InvalidParams(format!(
                "exact length D_{} = {d} outside the supported range 30..=72",
                i + 1
            )));
        }
    }

    let mut b = ScheduleBuilder {
        script: Vec::with_capacity(crate::params::WITNESS_SCRIPT_LEN),
        stack: schedule64_witness_layout()
            .into_iter()
            .map(SimItem::Witness)
            .collect(),
        max_fixed_depth: 0,
    };
    // Pool pushes: deepest entry first, entry 0 on top (depth 0).
    for entry in (0..POOL_SIZE_N).rev() {
        b.script.push(20);
        b.script.extend_from_slice(&pool.commitments[entry]);
        b.stack.push(SimItem::Pool(entry));
    }
    // Selections and pins in removal order.
    let mut pos = 1u8;
    let mut pin = 1u8;
    for is_pin in crate::sigma::REMOVAL_ORDER {
        if is_pin {
            b.pin(pin);
            pin += 1;
        } else {
            b.selection(pos);
            pos += 1;
        }
    }
    debug_assert_eq!(pos as usize, POSITIONS_H + 1);
    debug_assert_eq!(pin as usize, PINS_C + 1);
    // Clear the surviving commitments.
    let remaining = b
        .stack
        .iter()
        .filter(|i| matches!(i, SimItem::Pool(_)))
        .count();
    debug_assert_eq!(remaining, POOL_SIZE_N - POSITIONS_H - PINS_C);
    for _ in 0..remaining / 2 {
        b.op(OP_2DROP);
        b.stack.pop();
        b.stack.pop();
    }
    // ECDSA blocks in position order.
    for l in 1..=POSITIONS_H as u8 {
        b.ecdsa_block(l, d_lengths[(l - 1) as usize]);
    }
    debug_assert_eq!(b.stack, vec![SimItem::Witness(WitnessSlot::SigOrd)]);
    // Ordinary pubkey + final check.
    b.script.push(33);
    b.script.extend_from_slice(ordinary_pubkey);
    b.op(OP_CHECKSIG);

    let ops = count_ops(&b.script).unwrap_or(usize::MAX);
    if b.script.len() != crate::params::WITNESS_SCRIPT_LEN
        || ops != crate::params::WITNESS_SCRIPT_OPS
        || b.max_fixed_depth > 127
    {
        return Err(PqsbError::ScriptPolicy(format!(
            "schedule simulation produced {} bytes / {ops} counted ops / max fixed depth {} \
             (published budget is {} bytes / {} ops, depths in 2-byte pushes); refusing",
            b.script.len(),
            b.max_fixed_depth,
            crate::params::WITNESS_SCRIPT_LEN,
            crate::params::WITNESS_SCRIPT_OPS
        )));
    }
    Ok(b.script)
}

/// Count ops the Bitcoin way (`CScript::GetOpCount`): every opcode
/// byte greater than OP_16 (0x60) outside push payloads counts one,
/// except OP_CHECKMULTISIG variants (absent here). Returns None on a
/// truncated push.
pub fn count_ops(script: &[u8]) -> Option<usize> {
    let mut ops = 0usize;
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => {
                i += op as usize;
                if i > script.len() {
                    return None;
                }
            }
            0x4c => {
                if i >= script.len() {
                    return None;
                }
                let len = script[i] as usize;
                i += 1 + len;
                if i > script.len() {
                    return None;
                }
            }
            0x4d => {
                if i + 2 > script.len() {
                    return None;
                }
                let len = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i += 2 + len;
                if i > script.len() {
                    return None;
                }
            }
            0x4e => {
                if i + 4 > script.len() {
                    return None;
                }
                let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4 + len;
                if i > script.len() {
                    return None;
                }
            }
            _ => {
                if op > 0x60 {
                    ops += 1;
                }
            }
        }
    }
    Some(ops)
}

/// Byte offsets just past each OP_CODESEPARATOR *opcode* (push
/// payloads are skipped, so a commitment byte equal to 0xab is never
/// mistaken for a separator). These offsets define the BIP 143
/// scriptCode suffixes for the chained digests.
pub fn codeseparator_suffix_starts(script: &[u8]) -> Option<Vec<usize>> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => {
                i += op as usize;
                if i > script.len() {
                    return None;
                }
            }
            0x4c => {
                if i >= script.len() {
                    return None;
                }
                let len = script[i] as usize;
                i += 1 + len;
                if i > script.len() {
                    return None;
                }
            }
            0x4d => {
                if i + 2 > script.len() {
                    return None;
                }
                let len = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i += 2 + len;
                if i > script.len() {
                    return None;
                }
            }
            0x4e => {
                if i + 4 > script.len() {
                    return None;
                }
                let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4 + len;
                if i > script.len() {
                    return None;
                }
            }
            OP_CODESEPARATOR => starts.push(i),
            _ => {}
        }
    }
    Some(starts)
}

/// BIP 141 nested-SegWit wrapper material for a witness script:
/// redeemScript = OP_0 <SHA256(script)> (34 B), funded as P2SH so
/// Omni's classical solver attributes the prevout (design doc
/// section 2; the attribution itself is Gate 1's regtest burden).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2shP2wshWrapper {
    /// The 32-byte witness program (SHA256 of the witness script).
    pub witness_program: [u8; 32],
    /// The 34-byte redeemScript pushed in the spend's scriptSig.
    pub redeem_script: Vec<u8>,
    /// HASH160(redeem_script): the P2SH script hash.
    pub script_hash: [u8; 20],
    /// The 23-byte P2SH scriptPubKey that funds the lock:
    /// OP_HASH160 <script_hash> OP_EQUAL.
    pub script_pubkey: Vec<u8>,
}

impl P2shP2wshWrapper {
    /// scriptSig for the spend input: a single push of the 34-byte
    /// redeemScript (BIP 141 nested SegWit; push-only).
    pub fn script_sig(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(1 + self.redeem_script.len());
        s.push(self.redeem_script.len() as u8);
        s.extend_from_slice(&self.redeem_script);
        s
    }
}

/// Derives wrapper material from a built witness script.
pub fn wrap_p2sh_p2wsh(witness_script: &[u8]) -> Result<P2shP2wshWrapper, PqsbError> {
    if witness_script.is_empty() {
        return Err(PqsbError::InvalidParams(
            "empty witness script cannot be wrapped".into(),
        ));
    }
    if witness_script.len() > MAX_STANDARD_WITNESS_SCRIPT_SIZE {
        return Err(PqsbError::ScriptPolicy(format!(
            "witness script is {} bytes > {MAX_STANDARD_WITNESS_SCRIPT_SIZE} policy",
            witness_script.len()
        )));
    }
    let witness_program = sha256(witness_script);
    let mut redeem_script = Vec::with_capacity(34);
    redeem_script.push(OP_0);
    redeem_script.push(32);
    redeem_script.extend_from_slice(&witness_program);
    let script_hash = hash160(&redeem_script);
    let script_pubkey = p2sh_script_pubkey(&script_hash);
    Ok(P2shP2wshWrapper {
        witness_program,
        redeem_script,
        script_hash,
        script_pubkey,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::SecretPool;
    use crate::params::{PqsbParams, SecurityProfile, POOL_SIZE_N};
    use mastercoin_wire::Network;

    fn prototype_pool() -> (SecretPool, CommitmentPool, PuzzleParams) {
        let puzzle = PuzzleParams::prototype_test();
        let secrets = SecretPool::from_seed(&[7u8; 32], puzzle.pool_size).unwrap();
        let pool = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
        (secrets, pool, puzzle)
    }

    #[test]
    fn wrong_sized_pool_is_refused() {
        assert!(CommitmentPool::new(vec![]).is_err());
        assert!(CommitmentPool::new(vec![[1u8; 20]; POOL_SIZE_N - 1]).is_err());
        // NOTE: sub-job 1 accepted 105 identical commitments; sub-job 2
        // refuses duplicates, so build 105 distinct entries here.
        let distinct: Vec<Commitment> = (0..POOL_SIZE_N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = (i + 1) as u8;
                c
            })
            .collect();
        assert!(CommitmentPool::new(distinct.clone()).is_ok());
        let mut dup = distinct.clone();
        dup[1] = dup[0];
        assert!(CommitmentPool::new(dup).is_err());
        assert!(CommitmentPool::new(
            (0..=POOL_SIZE_N)
                .map(|i| {
                    let mut c = [0u8; 20];
                    c[0] = (i + 1) as u8;
                    c[1] = (i / 256) as u8;
                    c
                })
                .collect::<Vec<_>>()
        )
        .is_err());
        assert!(CommitmentPool::new_sized(vec![[1u8; 20]; 3], 4).is_err());
    }

    #[test]
    fn zero_commitment_is_refused() {
        assert!(CommitmentPool::new(vec![[0u8; 20]; POOL_SIZE_N]).is_err());
    }

    #[test]
    fn prototype_script_shape_and_policy() {
        let (_secrets, pool, puzzle) = prototype_pool();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        // Exact size formula and op accounting agree with a generic
        // recount over the bytes (independent second route).
        assert_eq!(script.len(), 3 * (5 + 16 * 24) + 1);
        assert_eq!(count_ops(&script), Some(156));
        assert_eq!(prototype_script_ops(16, 3), 156);
        assert!(script.len() <= MAX_STANDARD_WITNESS_SCRIPT_SIZE);
        // Structure: first byte HASH160, last byte OP_1, one
        // code-separator suffix per position, h+1 suffixes total.
        assert_eq!(script[0], OP_HASH160);
        assert_eq!(*script.last().unwrap(), OP_1);
        let starts = codeseparator_suffix_starts(&script).unwrap();
        assert_eq!(starts.len(), puzzle.positions);
        // The pool's commitments are embedded verbatim.
        for c in &pool.commitments {
            assert!(script.windows(20).any(|w| w == c.as_slice()));
        }
    }

    #[test]
    fn published_parameters_refuse_with_computed_policy_error() {
        // Schedule v0's honesty check is unchanged: at published
        // parameters v0 computes 2,552 counted ops and refuses. The
        // schedule-6.4 builder is what now fits (next test); this
        // test was retargeted from `build_witness_script` (which now
        // builds the real schedule) to the v0 builder it measured.
        let puzzle = PuzzleParams::published(SecurityProfile::Bits88);
        let distinct: Vec<Commitment> = (0..POOL_SIZE_N)
            .map(|i| {
                let mut c = [0u8; 20];
                c[0] = (i + 1) as u8;
                c
            })
            .collect();
        let pool = CommitmentPool::new(distinct).unwrap();
        match build_prototype_witness_script(&pool, &puzzle) {
            Err(PqsbError::ScriptPolicy(m)) => assert!(m.contains("2552"), "got: {m}"),
            other => panic!("expected ScriptPolicy refusal, got {other:?}"),
        }
    }

    #[test]
    fn schedule64_builds_published_parameters_within_budget() {
        // The success bar: at N=105/h=8 the builder emits exactly
        // the published 2,526 bytes at exactly 201 counted ops, for
        // every security profile (only D_1's byte value differs).
        let secrets = SecretPool::from_seed(&[7u8; 32], POOL_SIZE_N).unwrap();
        let canon = crate::sigma::canonical_pool(&secrets).unwrap();
        let pool = CommitmentPool::new(crate::sigma::sigma_commitments(&canon)).unwrap();
        let ordinary = mastercoin_tx::crypto::SecretKey::from_bytes(
            [0x24u8; 32],
            Network::Regtest,
        )
        .unwrap()
        .compressed_pubkey();
        for profile in [
            SecurityProfile::Bits80,
            SecurityProfile::Bits88,
            SecurityProfile::Bits95,
            SecurityProfile::Bits96,
        ] {
            let params = PqsbParams::new(profile, Network::Regtest).unwrap();
            let script = build_witness_script(&params, &pool, &ordinary).unwrap();
            assert_eq!(script.len(), crate::params::WITNESS_SCRIPT_LEN, "{profile:?}");
            assert_eq!(count_ops(&script), Some(crate::params::WITNESS_SCRIPT_OPS));
            assert!(script.len() <= MAX_STANDARD_WITNESS_SCRIPT_SIZE);
            // Structure: first push is the deepest commitment
            // (entry 104), 8 separators, pubkey+CHECKSIG tail.
            assert_eq!(script[0], 20);
            assert_eq!(&script[1..21], pool.commitments[POOL_SIZE_N - 1].as_slice());
            assert_eq!(
                codeseparator_suffix_starts(&script).unwrap().len(),
                crate::params::POSITIONS_H
            );
            let tail = &script[script.len() - 35..];
            assert_eq!(tail[0], 33);
            assert_eq!(&tail[1..34], ordinary.as_slice());
            assert_eq!(tail[34], OP_CHECKSIG);
            // Every commitment is embedded exactly once as a pool push.
            for c in &pool.commitments {
                assert_eq!(script.windows(20).filter(|w| *w == c.as_slice()).count(), 1);
            }
        }
        // Witness accounting: 44 items in the one shared layout.
        let layout = schedule64_witness_layout();
        assert_eq!(layout.len(), crate::params::WITNESS_ITEMS);
        assert_eq!(layout[0], WitnessSlot::SigOrd);
        assert_eq!(*layout.last().unwrap(), WitnessSlot::W(1));
        // Bad inputs refuse.
        let small = CommitmentPool::new_sized(vec![[1u8; 20], [2u8; 20], [3u8; 20]], 3).unwrap();
        assert!(build_schedule64_witness_script(&small, &ordinary, &[59; 8]).is_err());
        assert!(build_schedule64_witness_script(&pool, &[0u8; 33], &[59; 8]).is_err());
        assert!(build_schedule64_witness_script(&pool, &ordinary, &[20; 8]).is_err());
    }

    #[test]
    fn wrapper_derivation_is_bip141_exact() {
        let (_secrets, pool, puzzle) = prototype_pool();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();
        let w = wrap_p2sh_p2wsh(&script).unwrap();
        assert_eq!(w.witness_program, sha256(&script));
        assert_eq!(w.redeem_script.len(), 34);
        assert_eq!(w.redeem_script[0], OP_0);
        assert_eq!(w.redeem_script[1], 32);
        assert_eq!(&w.redeem_script[2..], w.witness_program.as_slice());
        assert_eq!(w.script_hash, hash160(&w.redeem_script));
        assert_eq!(w.script_pubkey, p2sh_script_pubkey(&w.script_hash));
        assert_eq!(w.script_pubkey.len(), 23);
        let sig = w.script_sig();
        assert_eq!(sig.len(), 35);
        assert_eq!(sig[0], 34);
        assert_eq!(&sig[1..], w.redeem_script.as_slice());
        assert!(wrap_p2sh_p2wsh(&[]).is_err());
    }

    #[test]
    fn separator_inside_push_payload_is_not_a_separator() {
        // A 20-byte push whose payload starts with 0xab must not be
        // counted as OP_CODESEPARATOR by either scanner.
        let mut script = vec![20u8];
        script.extend_from_slice(&[OP_CODESEPARATOR; 20]);
        script.push(OP_CODESEPARATOR);
        assert_eq!(codeseparator_suffix_starts(&script).unwrap(), vec![22]);
        assert_eq!(count_ops(&script), Some(1));
        assert_eq!(count_ops(&[20u8, 1, 2]), None); // truncated push
    }
}

