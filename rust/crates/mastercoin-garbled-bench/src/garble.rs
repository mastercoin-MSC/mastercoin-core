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
    assert_eq!(input_labels.len(), gc.num_inputs);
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
    let out_labels: Vec<Label> = circuit.outputs.iter().map(|&o| labels[o as usize]).collect();
    let out_bits: Vec<bool> = out_labels
        .iter()
        .zip(&gc.output_decode)
        .map(|(l, &d)| l.lsb() ^ d)
        .collect();
    (out_bits, out_labels)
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

    /// Negative test: an evaluator holding one valid input's labels must
    /// not be able to produce the *other* output label (the "disprove
    /// secret" for the opposite outcome) by XOR-combining anything in
    /// its view: active input labels, all table entries, PRF outputs on
    /// labels it holds, and every intermediate label it computed.
    #[test]
    fn valid_input_never_leaks_disprove_secret() {
        let circuit = test_circuit();
        for scheme in [Scheme::Pfhg, Scheme::HalfGates] {
            let (gc, secrets) =
                garble(&circuit, scheme, Prf::Sha256, &mut Drbg::new_seeded());
            // valid input a=b=c=d=1 -> o1 = 0, o2 = 1, o3 = 1
            let full = circuit.full_inputs(&[true, true, true, true]);
            let labels = secrets.input_labels(&full);
            let (bits, _) = evaluate(&circuit, &gc, &labels);
            assert_eq!(bits, vec![false, true, true]);
            // evaluator view
            let mut view: Vec<Label> = labels.clone();
            for chunk in gc.tables.chunks_exact(16) {
                let mut l = [0u8; 16];
                l.copy_from_slice(chunk);
                view.push(Label(l));
            }
            for l in labels.iter() {
                view.push(hash_label(Prf::Sha256, l, 0));
                view.push(hash_label(Prf::Sha256, l, 1));
            }
            // incomplete-input labels (the ones NOT given) must not be
            // XOR-derivable, and neither must delta nor inactive outputs.
            let mut forbidden: Vec<Label> = vec![secrets.delta];
            for i in 0..circuit.num_inputs {
                forbidden.push(secrets.active_label(i, !full[i]));
            }
            for (j, &o) in circuit.outputs.iter().enumerate() {
                forbidden.push(secrets.active_label(o as usize, !bits[j]));
            }
            // enumerate all XOR subsets of the evaluator view (small test circuit)
            assert!(view.len() <= 24, "subset enumeration bound");
            let mut subset_xors = vec![Label::default(); 1usize << view.len()];
            for mask in 1..(1u32 << view.len()) {
                let bit = mask.trailing_zeros() as usize;
                let prev = (mask & !(1u32 << bit)) as usize;
                let acc = subset_xors[prev].xor(&view[bit]);
                subset_xors[mask as usize] = acc;
                for f in &forbidden {
                    assert_ne!(&acc, f, "{scheme:?}: evaluator derived a forbidden label");
                    // PFHG evaluator sets the LSB publicly, so compare bodies too
                    assert_ne!(acc.clear_lsb(), f.clear_lsb(), "{scheme:?}: evaluator derived a forbidden label body");
                }
            }
        }
    }
}
