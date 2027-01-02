//! Free-XOR garbling with Half-Gates (Zahur–Rosulek–Evans 2015,
//! 32 B/AND) and privacy-free half-gates (PFHG, 16 B/AND), over a
//! SHA-256 or BLAKE3 label PRF `H(label, tweak) -> 128 bits`.
//!
//! Labels are 128-bit; the global offset `delta` has LSB 1 and is drawn
//! fresh per garbling instance from [`crate::entropy`] — there is no
//! fixed or public delta anywhere in this harness.
//!
//! Half-Gates AND (tweaks `2j`, `2j+1` for AND-ordinal `j`), with
//! `pa = lsb(A0)`, `pb = lsb(B0)`:
//! `TG = H(A0) ^ H(A1) ^ (pb ? delta : 0)`,
//! `TE = H(B0) ^ H(B1) ^ A0`,
//! `C0 = H(A_{pa}) ^ H(B_{pb}) ^ (pa&pb ? delta : 0)`.
//! Evaluation: `H(Ka) ^ H(Kb) ^ (sa?TG:0) ^ (sb?TE:0) ^ (sb?Ka:0)`
//! where `sa=lsb(Ka)`, `sb=lsb(Kb)`; this equals `C0 ^ (a&b)*delta`.
//!
//! PFHG AND: every 0-label has LSB 0, so `lsb(active) = wire value`
//! (the evaluator learns all wire values — privacy-free by design).
//! One ciphertext `T = H(B0) ^ H(B1) ^ A0`, `C0 = clear_lsb(H(B0))`.
//! Evaluation computes the raw label as in the evaluator half-gate,
//! then clears the LSB and sets it to the (public) value `a&b`.

use crate::blake3::blake3;
use crate::circuit::{Circuit, Gate};
use crate::entropy::Drbg;
use crate::sha256::sha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Label(pub [u8; 16]);

impl Label {
    pub fn xor(&self, o: &Label) -> Label {
        let mut b = [0u8; 16];
        for i in 0..16 {
            b[i] = self.0[i] ^ o.0[i];
        }
        Label(b)
    }
    pub fn lsb(&self) -> bool {
        self.0[0] & 1 == 1
    }
    pub fn clear_lsb(&self) -> Label {
        let mut b = self.0;
        b[0] &= 0xfe;
        Label(b)
    }
    pub fn with_lsb(&self, v: bool) -> Label {
        let mut b = self.clear_lsb().0;
        if v {
            b[0] |= 1;
        }
        Label(b)
    }
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 16]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prf {
    Sha256,
    Blake3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Privacy-free half-gates: 16 bytes per AND gate.
    Pfhg,
    /// Zahur–Rosulek–Evans half-gates: 32 bytes per AND gate.
    HalfGates,
}

impl Scheme {
    pub fn bytes_per_and(&self) -> usize {
        match self {
            Scheme::Pfhg => 16,
            Scheme::HalfGates => 32,
        }
    }
}

/// H(label, tweak) truncated to 128 bits. Fixed-key style domain
/// separation: "MGB1" || label || tweak_le.
pub fn hash_label(prf: Prf, label: &Label, tweak: u64) -> Label {
    let mut inp = [0u8; 4 + 16 + 8];
    inp[..4].copy_from_slice(b"MGB1");
    inp[4..20].copy_from_slice(&label.0);
    inp[20..28].copy_from_slice(&tweak.to_le_bytes());
    let digest = match prf {
        Prf::Sha256 => sha256(&inp),
        Prf::Blake3 => blake3(&inp),
    };
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    Label(out)
}

pub struct GarbledCircuit {
    pub scheme: Scheme,
    pub prf: Prf,
    /// flat garbled tables, `bytes_per_and` bytes per AND gate, AND-ordinal order
    pub tables: Vec<u8>,
    /// decoding bit per output wire: value = lsb(active label) ^ decode
    pub output_decode: Vec<bool>,
    /// active labels for constant input wires, wire order of const_inputs
    pub const_labels: Vec<Label>,
    pub num_inputs: usize,
    pub num_wires: usize,
}

/// Garbler-side secrets kept for tests/benchmark accounting.
pub struct GarblerSecrets {
    pub delta: Label,
    /// 0-label of every wire
    pub zero_labels: Vec<Label>,
}

impl GarblerSecrets {
    pub fn active_label(&self, wire: usize, value: bool) -> Label {
        if value {
            self.zero_labels[wire].xor(&self.delta)
        } else {
            self.zero_labels[wire]
        }
    }
    /// input labels for a full input assignment (garbler -> evaluator handoff)
    pub fn input_labels(&self, full_inputs: &[bool]) -> Vec<Label> {
        full_inputs
            .iter()
            .enumerate()
            .map(|(i, &v)| self.active_label(i, v))
            .collect()
    }
}

pub fn garble(circuit: &Circuit, scheme: Scheme, prf: Prf, rng: &mut Drbg) -> (GarbledCircuit, GarblerSecrets) {
    let mut delta = Label(rng.bytes::<16>());
    delta.0[0] |= 1; // permute bit must flip with value
    let n = circuit.num_wires();
    let mut zero: Vec<Label> = vec![Label::default(); n];
    for i in 0..circuit.num_inputs {
        let mut l = Label(rng.bytes::<16>());
        if scheme == Scheme::Pfhg {
            l = l.clear_lsb();
        }
        zero[i] = l;
    }
    let mut tables: Vec<u8> = Vec::with_capacity(circuit.and_count() * scheme.bytes_per_and());
    let mut and_ordinal: u64 = 0;
    for (i, gate) in circuit.gates.iter().enumerate() {
        let out = circuit.num_inputs + i;
        match *gate {
            Gate::Xor(a, b) => {
                zero[out] = zero[a as usize].xor(&zero[b as usize]);
            }
            Gate::And(a, b) => {
                let a0 = zero[a as usize];
                let b0 = zero[b as usize];
                let a1 = a0.xor(&delta);
                let b1 = b0.xor(&delta);
                match scheme {
                    Scheme::HalfGates => {
                        let ha0 = hash_label(prf, &a0, 2 * and_ordinal);
                        let ha1 = hash_label(prf, &a1, 2 * and_ordinal);
                        let hb0 = hash_label(prf, &b0, 2 * and_ordinal + 1);
                        let hb1 = hash_label(prf, &b1, 2 * and_ordinal + 1);
                        let (pa, pb) = (a0.lsb(), b0.lsb());
                        let mut tg = ha0.xor(&ha1);
                        if pb {
                            tg = tg.xor(&delta);
                        }
                        let te = hb0.xor(&hb1).xor(&a0);
                        let ha_pa = if pa { ha1 } else { ha0 };
                        let hb_pb = if pb { hb1 } else { hb0 };
                        let mut c0 = ha_pa.xor(&hb_pb);
                        if pa && pb {
                            c0 = c0.xor(&delta);
                        }
                        tables.extend_from_slice(&tg.0);
                        tables.extend_from_slice(&te.0);
                        zero[out] = c0;
                    }
                    Scheme::Pfhg => {
                        debug_assert!(!a0.lsb() && !b0.lsb(), "PFHG invariant: 0-labels have LSB 0");
                        let hb0 = hash_label(prf, &b0, and_ordinal);
                        let hb1 = hash_label(prf, &b1, and_ordinal);
                        let t = hb0.xor(&hb1).xor(&a0);
                        tables.extend_from_slice(&t.0);
                        zero[out] = hb0.clear_lsb();
                    }
                }
                and_ordinal += 1;
            }
        }
    }
    let output_decode = circuit
        .outputs
        .iter()
        .map(|&o| zero[o as usize].lsb())
        .collect();
    let const_labels = circuit
        .const_inputs
        .iter()
        .map(|&(w, v)| {
            if v {
                zero[w as usize].xor(&delta)
            } else {
                zero[w as usize]
            }
        })
        .collect();
    (
        GarbledCircuit {
            scheme,
            prf,
            tables,
            output_decode,
            const_labels,
            num_inputs: circuit.num_inputs,
            num_wires: n,
        },
        GarblerSecrets { delta, zero_labels: zero },
    )
}

/// Evaluate with active labels for every input wire (constants included).
/// Returns output bits and the active output labels (for authenticity checks).
pub fn evaluate(
    circuit: &Circuit,
    gc: &GarbledCircuit,
    input_labels: &[Label],
) -> (Vec<bool>, Vec<Label>) {
    let labels = evaluate_all_labels(circuit, gc, input_labels);
    let out_labels: Vec<Label> = circuit.outputs.iter().map(|&o| labels[o as usize]).collect();
    let out_bits: Vec<bool> = out_labels
        .iter()
        .zip(&gc.output_decode)
        .map(|(l, &d)| l.lsb() ^ d)
        .collect();
    (out_bits, out_labels)
}

/// Evaluate and return the active label of every wire (inputs,
/// intermediates, outputs), in wire order. This is the full label
/// trace an evaluator computes; anti-faking tests build the
/// evaluator view from it.
pub fn evaluate_all_labels(
    circuit: &Circuit,
    gc: &GarbledCircuit,
    input_labels: &[Label],
) -> Vec<Label> {
    assert_eq!(input_labels.len(), gc.num_inputs);
    assert_eq!(gc.num_wires, circuit.num_wires(), "garbled/circuit wire count mismatch");
    assert_eq!(gc.num_inputs, circuit.num_inputs, "garbled/circuit input count mismatch");
    assert_eq!(
        gc.tables.len(),
        circuit.and_count() * gc.scheme.bytes_per_and(),
        "garbled table length mismatch"
    );
    assert_eq!(gc.output_decode.len(), circuit.outputs.len(), "output decode length mismatch");
    let mut labels: Vec<Label> = vec![Label::default(); gc.num_wires];
    labels[..gc.num_inputs].copy_from_slice(input_labels);
    let bpa = gc.scheme.bytes_per_and();
    let mut and_ordinal: u64 = 0;
    for (i, gate) in circuit.gates.iter().enumerate() {
        let out = circuit.num_inputs + i;
        match *gate {
            Gate::Xor(a, b) => {
                labels[out] = labels[a as usize].xor(&labels[b as usize]);
            }
            Gate::And(a, b) => {
                let ka = labels[a as usize];
                let kb = labels[b as usize];
                let off = and_ordinal as usize * bpa;
                let out_label = match gc.scheme {
                    Scheme::HalfGates => {
                        let mut tg = [0u8; 16];
                        let mut te = [0u8; 16];
                        tg.copy_from_slice(&gc.tables[off..off + 16]);
                        te.copy_from_slice(&gc.tables[off + 16..off + 32]);
                        let (sa, sb) = (ka.lsb(), kb.lsb());
                        let mut v = hash_label(gc.prf, &ka, 2 * and_ordinal)
                            .xor(&hash_label(gc.prf, &kb, 2 * and_ordinal + 1));
                        if sa {
                            v = v.xor(&Label(tg));
                        }
                        if sb {
                            v = v.xor(&Label(te)).xor(&ka);
                        }
                        v
                    }
                    Scheme::Pfhg => {
                        let mut t = [0u8; 16];
                        t.copy_from_slice(&gc.tables[off..off + 16]);
                        let (a_val, b_val) = (ka.lsb(), kb.lsb());
                        let mut v = hash_label(gc.prf, &kb, and_ordinal);
                        if b_val {
                            v = v.xor(&Label(t)).xor(&ka);
                        }
                        v.with_lsb(a_val && b_val)
                    }
                };
                labels[out] = out_label;
                and_ordinal += 1;
            }
        }
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::Builder;

    fn test_circuit() -> Circuit {
        // f(a,b,c,d) = ((a&b) ^ (c&d), (a&b)&(c|d)) as outputs; or = not(and(not x,not y)) avoided:
        // (c|d) = c ^ d ^ (c&d)
        let mut b = Builder::new();
        let a = b.input();
        let bb = b.input();
        let c = b.input();
        let d = b.input();
        let ab = b.and(a, bb);
        let cd = b.and(c, d);
        let o1 = b.xor(ab, cd);
        let cxd = b.xor(c, d);
        let cor = b.xor(cxd, cd);
        let o2 = b.and(ab, cor);
        let o3 = b.not(o1);
        let _ = a;
        b.finish(vec![o1, o2, o3])
    }

    #[test]
    fn all_schemes_all_prfs_all_inputs() {
        let circuit = test_circuit();
        for scheme in [Scheme::Pfhg, Scheme::HalfGates] {
            for prf in [Prf::Sha256, Prf::Blake3] {
                let mut rng = Drbg::new_seeded();
                let (gc, secrets) = garble(&circuit, scheme, prf, &mut rng);
                assert_eq!(gc.tables.len(), circuit.and_count() * scheme.bytes_per_and());
                assert!(secrets.delta.lsb());
                // 4 free inputs (plus cached const1 from NOT)
                for mask in 0..16u32 {
                    let free: Vec<bool> = (0..4).map(|i| (mask >> i) & 1 == 1).collect();
                    let full = circuit.full_inputs(&free);
                    let expected = circuit.eval_plain(&full);
                    let labels = secrets.input_labels(&full);
                    let (bits, out_labels) = evaluate(&circuit, &gc, &labels);
                    assert_eq!(bits, expected, "{scheme:?}/{prf:?} mask={mask}");
                    // active output labels must be exactly the garbler's labels
                    for (j, &o) in circuit.outputs.iter().enumerate() {
                        assert_eq!(out_labels[j], secrets.active_label(o as usize, expected[j]));
                    }
                }
            }
        }
    }

    #[test]
    fn fresh_random_delta_per_instance() {
        let circuit = test_circuit();
        let (_, s1) = garble(&circuit, Scheme::HalfGates, Prf::Sha256, &mut Drbg::new_seeded());
        let (_, s2) = garble(&circuit, Scheme::HalfGates, Prf::Sha256, &mut Drbg::new_seeded());
        assert_ne!(s1.delta, s2.delta);
        assert_ne!(s1.zero_labels[0], s2.zero_labels[0]);
    }

    /// Circuit with shared left- and right-hand AND fan-out: wire `c`
    /// is the right input of three ANDs and `x` feeds two ANDs, as in
    /// `mul64_circuit` / the hash circuits (a wire reused across many
    /// AND gates). Outputs expose intermediates as well as the result.
    fn fanout_circuit() -> Circuit {
        let mut b = Builder::new();
        let a = b.input();
        let bb = b.input();
        let c = b.input();
        let x = b.and(a, c);
        let y = b.and(bb, c);
        let z = b.and(x, c);
        let w = b.and(x, y);
        let o = b.xor(z, w);
        b.finish(vec![x, y, z, w, o])
    }

    fn label_vec(l: &Label, scheme: Scheme) -> u128 {
        // PFHG sets the LSB publicly, so only the 127-bit body is secret.
        let v = u128::from_le_bytes(l.0);
        if scheme == Scheme::Pfhg { v & !1 } else { v }
    }

    /// XOR-span over GF(2)^128 via Gaussian elimination, so the leak
    /// check scales to views with far more than 24 vectors.
    struct Span {
        basis: [u128; 128],
    }
    impl Span {
        fn new() -> Self {
            Span { basis: [0; 128] }
        }
        fn reduce(&self, mut v: u128) -> u128 {
            while v != 0 {
                let p = 127 - v.leading_zeros() as usize;
                if self.basis[p] == 0 {
                    break;
                }
                v ^= self.basis[p];
            }
            v
        }
        fn insert(&mut self, v: u128) {
            let r = self.reduce(v);
            if r != 0 {
                let p = 127 - r.leading_zeros() as usize;
                self.basis[p] = r;
            }
        }
        fn contains(&self, v: u128) -> bool {
            v != 0 && self.reduce(v) == 0
        }
    }

    /// Tweaks used by AND-ordinal `j` under `scheme` (must mirror garble/evaluate).
    fn and_tweaks(scheme: Scheme, j: u64) -> Vec<u64> {
        match scheme {
            Scheme::HalfGates => vec![2 * j, 2 * j + 1],
            Scheme::Pfhg => vec![j],
        }
    }

    /// PRF outputs the evaluator actually computes while evaluating:
    /// one (active label, gate tweak) pair per AND input it hashes.
    fn evaluated_prf_outputs(circuit: &Circuit, gc: &GarbledCircuit, all: &[Label]) -> Vec<Label> {
        let mut out = Vec::new();
        let mut j: u64 = 0;
        for g in &circuit.gates {
            if let Gate::And(a, b) = *g {
                match gc.scheme {
                    Scheme::HalfGates => {
                        out.push(hash_label(gc.prf, &all[a as usize], 2 * j));
                        out.push(hash_label(gc.prf, &all[b as usize], 2 * j + 1));
                    }
                    Scheme::Pfhg => out.push(hash_label(gc.prf, &all[b as usize], j)),
                }
                j += 1;
            }
        }
        out
    }
    /// Attack check: garble once, evaluate one honest input, then
    /// confirm the evaluator cannot XOR-derive `delta` or any inactive
    /// wire label from its full view. When `exhaustive_prf` is set the
    /// view also contains H(label, tweak) for every held/computed
    /// label crossed with every gate tweak in the circuit (the hash
    /// is public, so an attacker can compute all of them); large
    /// circuits use the actually-evaluated PRF outputs instead so the
    /// view stays linear in circuit size.
    fn assert_no_disprove_leak(circuit: &Circuit, scheme: Scheme, prf: Prf, free: &[bool], exhaustive_prf: bool) {
        let (gc, secrets) = garble(circuit, scheme, prf, &mut Drbg::new_seeded());
        let full = circuit.full_inputs(free);
        let plain = circuit.eval_plain_wires(&full);
        let labels = secrets.input_labels(&full);
        let (bits, out_labels) = evaluate(circuit, &gc, &labels);
        assert_eq!(bits, circuit.eval_plain(&full), "{scheme:?}/{prf:?}");
        let all = evaluate_all_labels(circuit, &gc, &labels);
        for (j, &o) in circuit.outputs.iter().enumerate() {
            assert_eq!(out_labels[j], all[o as usize]);
            assert_eq!(all[o as usize], secrets.active_label(o as usize, plain[o as usize]));
        }
        // Derivable view: inputs + tables + evaluated PRF outputs.
        let mut derivable: Vec<Label> = labels.clone();
        for chunk in gc.tables.chunks_exact(16) {
            let mut l = [0u8; 16];
            l.copy_from_slice(chunk);
            derivable.push(Label(l));
        }
        derivable.extend(evaluated_prf_outputs(circuit, &gc, &all));
        if exhaustive_prf {
            // Every label that ever enters the PRF in garble/evaluate
            // (the active label of each AND input wire), crossed with
            // every gate tweak in the circuit: the hash is public, so
            // the attacker can compute all of these, not only the
            // pairs honest evaluation happens to use.
            let n_and = circuit.and_count() as u64;
            let tweaks: Vec<u64> = (0..n_and).flat_map(|j| and_tweaks(scheme, j)).collect();
            let mut and_input_wires: Vec<u32> = Vec::new();
            for g in &circuit.gates {
                if let Gate::And(a, b) = *g {
                    for w in [a, b] {
                        if !and_input_wires.contains(&w) {
                            and_input_wires.push(w);
                        }
                    }
                }
            }
            for &w in &and_input_wires {
                for &t in &tweaks {
                    derivable.push(hash_label(prf, &all[w as usize], t));
                }
            }
        }
        // Span membership is only meaningful while the view cannot
        // span all of GF(2)^128: keep the full view well under 128
        // vectors so a random forbidden label lands in it with
        // probability at most ~2^-18. Large circuits are covered by
        // the bounded fan-out cancellation attack below instead.
        assert!(
            derivable.len() + all.len() <= 110,
            "span leak check requires a small-circuit view, got {} vectors",
            derivable.len() + all.len()
        );
        let mut deriv_span = Span::new();
        for l in &derivable {
            deriv_span.insert(label_vec(l, scheme));
        }
        // Sanity (non-vacuity): every active wire label the evaluator
        // legitimately computes must be XOR-derivable from this view.
        // Omitting a gate tweak or an intermediate PRF output breaks
        // this for downstream AND gates, so the view is proven complete.
        for (w, l) in all.iter().enumerate() {
            assert!(
                deriv_span.contains(label_vec(l, scheme)),
                "{scheme:?}/{prf:?}: active label of wire {w} not in span(view); view is incomplete"
            );
        }
        // Full view adds the computed active labels themselves.
        let mut full_span = deriv_span;
        for l in &all {
            full_span.insert(label_vec(l, scheme));
        }
        // Forbidden: delta and the inactive label of every wire.
        assert!(
            !full_span.contains(label_vec(&secrets.delta, scheme)),
            "{scheme:?}/{prf:?}: evaluator derived global delta (forge any disprove label)"
        );
        for w in 0..circuit.num_wires() {
            let inactive = secrets.active_label(w, !plain[w]);
            assert!(
                !full_span.contains(label_vec(&inactive, scheme)),
                "{scheme:?}/{prf:?}: evaluator derived inactive label of wire {w}"
            );
        }
    }

    /// Negative test: an evaluator holding one valid input's labels must
    /// not be able to produce the *other* label of any wire (in
    /// particular the output "disprove secret" for the opposite
    /// outcome) by XOR-combining anything in its full view: active
    /// input labels, all table ciphertexts, every intermediate/output
    /// label it computed, and PRF outputs on labels it holds at every
    /// gate tweak. Checked by Gaussian elimination over GF(2)^128
    /// (PFHG: over the 127-bit secret body, LSB cleared), for both
    /// schemes, both PRFs, and every input assignment of both a plain
    /// and a shared-fan-out circuit.
    #[test]
    fn valid_input_never_leaks_disprove_secret() {
        for circuit in [test_circuit(), fanout_circuit()] {
            let n_free = circuit.free_input_count();
            for scheme in [Scheme::Pfhg, Scheme::HalfGates] {
                for prf in [Prf::Sha256, Prf::Blake3] {
                    for mask in 0..(1u32 << n_free) {
                        let free: Vec<bool> = (0..n_free).map(|i| (mask >> i) & 1 == 1).collect();
                        assert_no_disprove_leak(&circuit, scheme, prf, &free, true);
                    }
                }
            }
        }
    }
    /// Fan-out cancellation attack on a large circuit. Since every
    /// inactive label equals `active ^ delta`, leaking `delta` is the
    /// whole attack. The evaluator tries: (1) every single view value
    /// and every XOR of two view values (global weight <= 2 search via
    /// a hash set), and (2) for every pair of AND gates sharing a
    /// left or right input wire, XORs of their table rows with the
    /// active labels of the shared/other input wires (the structured
    /// weight <= 4 cancellations that a tweak-less PRF enables: rows
    /// of gates sharing wire B contain the same H(B0)^H(B1) term,
    /// which cancels and leaves A-labels whose XOR with the held
    /// active A-labels is 0 or `delta`).
    fn assert_no_fanout_cancellation(circuit: &Circuit, scheme: Scheme, prf: Prf, free: &[bool]) {
        use std::collections::{HashMap, HashSet};
        let (gc, secrets) = garble(circuit, scheme, prf, &mut Drbg::new_seeded());
        let full = circuit.full_inputs(free);
        let labels = secrets.input_labels(&full);
        let (bits, _) = evaluate(circuit, &gc, &labels);
        assert_eq!(bits, circuit.eval_plain(&full), "{scheme:?}/{prf:?}");
        let all = evaluate_all_labels(circuit, &gc, &labels);
        let delta = label_vec(&secrets.delta, scheme);
        let vec_of = |l: &Label| label_vec(l, scheme);
        // Full evaluator view as vectors.
        let mut view: Vec<u128> = labels.iter().map(vec_of).collect();
        let rows: Vec<Label> = gc
            .tables
            .chunks_exact(16)
            .map(|c| {
                let mut l = [0u8; 16];
                l.copy_from_slice(c);
                Label(l)
            })
            .collect();
        view.extend(rows.iter().map(vec_of));
        view.extend(all.iter().map(vec_of));
        view.extend(evaluated_prf_outputs(circuit, &gc, &all).iter().map(vec_of));
        // (1) weight <= 2 global search.
        let set: HashSet<u128> = view.iter().copied().collect();
        assert!(!set.contains(&delta), "{scheme:?}/{prf:?}: delta is a single view value");
        for &v in &view {
            assert!(
                !set.contains(&(delta ^ v)),
                "{scheme:?}/{prf:?}: delta is the XOR of two view values"
            );
        }
        // (2) structured cancellations over AND pairs sharing an input.
        let ands: Vec<(u32, u32)> = circuit
            .gates
            .iter()
            .filter_map(|g| if let Gate::And(a, b) = *g { Some((a, b)) } else { None })
            .collect();
        let rows_per_and = scheme.bytes_per_and() / 16;
        let row = |j: usize, r: usize| vec_of(&rows[j * rows_per_and + r]);
        let mut by_shared: HashMap<u32, Vec<usize>> = HashMap::new();
        for (j, &(a, b)) in ands.iter().enumerate() {
            by_shared.entry(a).or_default().push(j);
            if b != a {
                by_shared.entry(b).or_default().push(j);
            }
        }
        for group in by_shared.values() {
            for x in 0..group.len() {
                for y in (x + 1)..group.len() {
                    let (j, k) = (group[x], group[y]);
                    let (a1, b1) = ands[j];
                    let (a2, b2) = ands[k];
                    let held = [
                        vec_of(&all[a1 as usize]),
                        vec_of(&all[a2 as usize]),
                        vec_of(&all[b1 as usize]),
                        vec_of(&all[b2 as usize]),
                    ];
                    for r1 in 0..rows_per_and {
                        for r2 in 0..rows_per_and {
                            let base = row(j, r1) ^ row(k, r2);
                            // base alone, base with each pair of held labels, base with each single.
                            let mut combos = vec![base];
                            for h in held {
                                combos.push(base ^ h);
                            }
                            combos.push(base ^ held[0] ^ held[1]);
                            combos.push(base ^ held[2] ^ held[3]);
                            combos.push(base ^ held[0] ^ held[3]);
                            combos.push(base ^ held[1] ^ held[2]);
                            for c in combos {
                                assert_ne!(
                                    c, delta,
                                    "{scheme:?}/{prf:?}: fan-out cancellation of ANDs {j},{k} derived delta"
                                );
                                assert_ne!(
                                    c, 0,
                                    "{scheme:?}/{prf:?}: fan-out cancellation of ANDs {j},{k} collapsed to zero (shared PRF term)"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Same attack on a real fan-out-heavy circuit: in `mul64_circuit`
    /// each `c[j]` wire is the right AND input of 32 gates and each
    /// `a[i]` the left input of 32 gates. This is the shape where a
    /// tweak-less or identity PRF leaks `delta` by XORing two table
    /// rows that share a right input with the two left input labels.
    #[test]
    fn valid_input_never_leaks_on_mul64_fanout() {
        use crate::circuit::u32_bits_le;
        let circuit = crate::field_circuits::mul64_circuit();
        for scheme in [Scheme::Pfhg, Scheme::HalfGates] {
            for prf in [Prf::Sha256, Prf::Blake3] {
                for &(x, y) in &[(1u32, 0u32), (0x1234_5678, 0x9abc_def0), (u32::MAX, 2)] {
                    let mut free: Vec<bool> = Vec::new();
                    free.extend_from_slice(&u32_bits_le(x));
                    free.extend_from_slice(&u32_bits_le(y));
                    assert_no_fanout_cancellation(&circuit, scheme, prf, &free);
                }
            }
        }
        // The small fan-out circuit gets the same structured attack
        // on every assignment, in addition to the span check above.
        let small = fanout_circuit();
        for scheme in [Scheme::Pfhg, Scheme::HalfGates] {
            for prf in [Prf::Sha256, Prf::Blake3] {
                for mask in 0..8u32 {
                    let free: Vec<bool> = (0..3).map(|i| (mask >> i) & 1 == 1).collect();
                    assert_no_fanout_cancellation(&small, scheme, prf, &free);
                }
            }
        }
    }

    /// The label PRF must be tweak-separated and must not be the
    /// identity or XOR-linear in its label input: if H ignored the
    /// tweak, table rows of AND gates sharing an input wire would
    /// cancel to `delta`; if H(L) = L (or H(L^d) = H(L)^d), each PFHG
    /// table row would publish a wire label in plaintext.
    #[test]
    fn prf_is_tweak_separated_and_nonlinear() {
        let l = Label([
            0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        ]);
        let d = Label([
            0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x00,
        ]);
        for prf in [Prf::Sha256, Prf::Blake3] {
            let outs: Vec<Label> = (0..8u64).map(|t| hash_label(prf, &l, t)).collect();
            for i in 0..outs.len() {
                assert_ne!(outs[i], l, "{prf:?}: H(L,{i}) is the identity");
                assert_ne!(outs[i], l.xor(&d), "{prf:?}: H(L,{i}) leaks the shifted label");
                for j in (i + 1)..outs.len() {
                    assert_ne!(outs[i], outs[j], "{prf:?}: tweaks {i} and {j} not separated");
                }
                let shifted = hash_label(prf, &l.xor(&d), i as u64);
                assert_ne!(shifted, outs[i], "{prf:?}: H ignores its label input at tweak {i}");
                assert_ne!(shifted, outs[i].xor(&d), "{prf:?}: H is XOR-linear at tweak {i}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "garbled table length mismatch")]
    fn evaluate_rejects_truncated_tables() {
        let circuit = test_circuit();
        let (mut gc, secrets) =
            garble(&circuit, Scheme::Pfhg, Prf::Sha256, &mut Drbg::new_seeded());
        gc.tables.truncate(16);
        let labels = secrets.input_labels(&circuit.full_inputs(&[true, false, true, false]));
        let _ = evaluate(&circuit, &gc, &labels);
    }
}
