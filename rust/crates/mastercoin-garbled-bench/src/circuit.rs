//! Boolean circuit builder over {XOR, AND} with constant wires.
//! Rotations/shifts/permutations are free wiring. `NOT x` is built as
//! `x XOR const1`, which keeps the PFHG label invariant (every wire's
//! 0-label has permute bit 0) and costs no AND gates under Free-XOR.

pub type Wire = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Xor(Wire, Wire),
    And(Wire, Wire),
}

#[derive(Clone, Debug, Default)]
pub struct Circuit {
    /// gates in topological order; gate i produces wire num_inputs + i.
    pub gates: Vec<Gate>,
    /// input wires are 0..num_inputs; constants are inputs whose value
    /// is fixed in `const_inputs` (wire -> value).
    pub num_inputs: usize,
    pub const_inputs: Vec<(Wire, bool)>,
    pub outputs: Vec<Wire>,
}

#[derive(Clone, Debug, Default)]
pub struct Builder {
    gates: Vec<Gate>,
    num_inputs: usize,
    const_inputs: Vec<(Wire, bool)>,
    /// cached const wires
    zero: Option<Wire>,
    one: Option<Wire>,
}

impl Builder {
    pub fn new() -> Self {
        // Reserve wires 0 (const 0) and 1 (const 1) up front so no new
        // input wire is ever created after gates exist (gate output wire
        // ids are num_inputs + gate_index and must stay stable).
        Builder {
            gates: Vec::new(),
            num_inputs: 2,
            const_inputs: vec![(0, false), (1, true)],
            zero: Some(0),
            one: Some(1),
        }
    }
    pub fn input(&mut self) -> Wire {
        debug_assert!(self.gates.is_empty(), "inputs must be created before gates");
        let w = self.num_inputs as Wire;
        self.num_inputs += 1;
        w
    }
    pub fn inputs(&mut self, n: usize) -> Vec<Wire> {
        (0..n).map(|_| self.input()).collect()
    }
    pub fn constant(&mut self, v: bool) -> Wire {
        if let Some(w) = if v { self.one } else { self.zero } {
            return w;
        }
        let w = self.input();
        self.const_inputs.push((w, v));
        if v {
            self.one = Some(w);
        } else {
            self.zero = Some(w);
        }
        w
    }
    fn push(&mut self, g: Gate) -> Wire {
        let w = (self.num_inputs + self.gates.len()) as Wire;
        self.gates.push(g);
        w
    }
    pub fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        if a == b {
            return self.constant(false);
        }
        self.push(Gate::Xor(a, b))
    }
    pub fn and(&mut self, a: Wire, b: Wire) -> Wire {
        self.push(Gate::And(a, b))
    }
    pub fn not(&mut self, a: Wire) -> Wire {
        let one = self.constant(true);
        self.xor(a, one)
    }
    pub fn xor_many(&mut self, xs: &[Wire]) -> Wire {
        let mut acc = xs[0];
        for &x in &xs[1..] {
            acc = self.xor(acc, x);
        }
        acc
    }
    /// bit-vectors are little-endian (index 0 = LSB) throughout.
    pub fn add(&mut self, a: &[Wire], b: &[Wire]) -> Vec<Wire> {
        assert_eq!(a.len(), b.len());
        let mut out = Vec::with_capacity(a.len());
        let mut carry = self.constant(false);
        for i in 0..a.len() {
            let axb = self.xor(a[i], b[i]);
            let sum = self.xor(axb, carry);
            // carry = maj(a,b,carry) = (a&b) ^ (carry & (a^b))  -- 2 AND
            let ab = self.and(a[i], b[i]);
            let cx = self.and(carry, axb);
            carry = self.xor(ab, cx);
            out.push(sum);
        }
        out
    }
    /// addition that also returns final carry
    pub fn add_carry(&mut self, a: &[Wire], b: &[Wire]) -> (Vec<Wire>, Wire) {
        assert_eq!(a.len(), b.len());
        let mut out = Vec::with_capacity(a.len());
        let mut carry = self.constant(false);
        for i in 0..a.len() {
            let axb = self.xor(a[i], b[i]);
            let sum = self.xor(axb, carry);
            let ab = self.and(a[i], b[i]);
            let cx = self.and(carry, axb);
            carry = self.xor(ab, cx);
            out.push(sum);
        }
        (out, carry)
    }
    pub fn finish(self, outputs: Vec<Wire>) -> Circuit {
        Circuit {
            gates: self.gates,
            num_inputs: self.num_inputs,
            const_inputs: self.const_inputs,
            outputs,
        }
    }
}

impl Circuit {
    pub fn num_wires(&self) -> usize {
        self.num_inputs + self.gates.len()
    }
    pub fn and_count(&self) -> usize {
        self.gates.iter().filter(|g| matches!(g, Gate::And(..))).count()
    }
    pub fn xor_count(&self) -> usize {
        self.gates.iter().filter(|g| matches!(g, Gate::Xor(..))).count()
    }
    /// AND-gate ordinals: gate index -> ordinal among AND gates (for tweaks).
    pub fn eval_plain(&self, inputs: &[bool]) -> Vec<bool> {
        assert_eq!(inputs.len(), self.num_inputs);
        let mut w = vec![false; self.num_wires()];
        w[..self.num_inputs].copy_from_slice(inputs);
        for (i, g) in self.gates.iter().enumerate() {
            let out = self.num_inputs + i;
            w[out] = match *g {
                Gate::Xor(a, b) => w[a as usize] ^ w[b as usize],
                Gate::And(a, b) => w[a as usize] && w[b as usize],
            };
        }
        self.outputs.iter().map(|&o| w[o as usize]).collect()
    }
    /// Plain value of every wire (inputs, intermediates, outputs).
    pub fn eval_plain_wires(&self, inputs: &[bool]) -> Vec<bool> {
        assert_eq!(inputs.len(), self.num_inputs);
        let mut w = vec![false; self.num_wires()];
        w[..self.num_inputs].copy_from_slice(inputs);
        for (i, g) in self.gates.iter().enumerate() {
            let out = self.num_inputs + i;
            w[out] = match *g {
                Gate::Xor(a, b) => w[a as usize] ^ w[b as usize],
                Gate::And(a, b) => w[a as usize] && w[b as usize],
            };
        }
        w
    }
    /// full input assignment given only the non-constant inputs in wire order
    pub fn full_inputs(&self, free_inputs: &[bool]) -> Vec<bool> {
        let mut w = vec![false; self.num_inputs];
        let mut is_const = vec![false; self.num_inputs];
        for &(wire, v) in &self.const_inputs {
            w[wire as usize] = v;
            is_const[wire as usize] = true;
        }
        let mut it = free_inputs.iter();
        for i in 0..self.num_inputs {
            if !is_const[i] {
                w[i] = *it.next().expect("free input count mismatch");
            }
        }
        assert!(it.next().is_none(), "too many free inputs");
        w
    }
    pub fn free_input_count(&self) -> usize {
        self.num_inputs - self.const_inputs.len()
    }
}

/// little-endian bit helpers
pub fn u32_bits_le(v: u32) -> [bool; 32] {
    let mut out = [false; 32];
    for i in 0..32 {
        out[i] = (v >> i) & 1 == 1;
    }
    out
}
pub fn bits_to_u32_le(bits: &[bool]) -> u32 {
    let mut v = 0u32;
    for i in 0..32 {
        if bits[i] {
            v |= 1 << i;
        }
    }
    v
}
/// bytes -> bits, MSB-first within each byte, then each 32-bit word
/// converted to the circuit's little-endian wire order happens at the
/// word level in the circuit builders; this helper gives wire order
/// directly: word w (big-endian u32 from bytes) as 32 LE bits.
pub fn bytes_to_word_bits(bytes: &[u8]) -> Vec<bool> {
    let mut out = Vec::with_capacity(bytes.len() * 8);
    for chunk in bytes.chunks(4) {
        let mut b = [0u8; 4];
        b[..chunk.len()].copy_from_slice(chunk);
        out.extend_from_slice(&u32_bits_le(u32::from_be_bytes(b)));
    }
    out
}
pub fn word_bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits.len() / 8);
    for chunk in bits.chunks(32) {
        out.extend_from_slice(&bits_to_u32_le(chunk).to_be_bytes());
    }
    out
}
