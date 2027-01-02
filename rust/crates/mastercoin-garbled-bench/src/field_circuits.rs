//! Boolean-circuit gate counts for the field arithmetic a garbled
//! mastercoin-stark verifier would pay for: BabyBear (p = 0x78000001)
//! add/mul building blocks and GF(2^128) multiplication (for the WHIR
//! cross-check). Counts are produced by actually building the circuits
//! with [`crate::circuit::Builder`] (schoolbook/ripple forms — an
//! optimised Wallace-tree / special-modulus reduction can shave a
//! small constant factor, which the extrapolation treats as a
//! sensitivity range, not as the headline number).

use crate::circuit::{Builder, Circuit, Wire};

pub const BABYBEAR_P: u32 = 0x7800_0001;

fn const_bits(b: &mut Builder, v: u32, n: usize) -> Vec<Wire> {
    (0..n).map(|i| b.constant((v >> i) & 1 == 1)).collect()
}

/// subtract with borrow-out: returns (a-b mod 2^n, borrow)
fn sub_borrow(b: &mut Builder, a: &[Wire], bb: &[Wire]) -> (Vec<Wire>, Wire) {
    let mut borrow = b.constant(false);
    let mut out = Vec::with_capacity(a.len());
    for i in 0..a.len() {
        let axb = b.xor(a[i], bb[i]);
        let diff = b.xor(axb, borrow);
        let na = b.not(a[i]);
        let t1 = b.and(na, bb[i]);
        let xnor = b.not(axb);
        let t2 = b.and(borrow, xnor);
        borrow = b.xor(t1, t2);
        out.push(diff);
    }
    (out, borrow)
}

fn select(b: &mut Builder, sel: Wire, x: &[Wire], y: &[Wire]) -> Vec<Wire> {
    // sel ? y : x  == x ^ (sel & (x^y))
    (0..x.len())
        .map(|i| {
            let d = b.xor(x[i], y[i]);
            let t = b.and(sel, d);
            b.xor(x[i], t)
        })
        .collect()
}

/// (a + b) mod p for a,b < p, 31-bit inputs.
pub fn babybear_add_circuit() -> Circuit {
    let mut b = Builder::new();
    let a: Vec<Wire> = (0..31).map(|_| b.input()).collect();
    let c: Vec<Wire> = (0..31).map(|_| b.input()).collect();
    let zero = b.constant(false);
    let mut a32 = a;
    a32.push(zero);
    let mut c32 = c;
    c32.push(zero);
    let (sum, _) = b.add_carry(&a32, &c32);
    let p = const_bits(&mut b, BABYBEAR_P, 32);
    let (diff, borrow) = sub_borrow(&mut b, &sum, &p);
    // borrow=1 means sum < p, keep sum; else take diff
    let nb = b.not(borrow);
    let out = select(&mut b, nb, &sum, &diff);
    b.finish(out[..31].to_vec())
}

/// 32x32 -> 64 unsigned multiply (schoolbook partial products + ripple adds).
pub fn mul64_circuit() -> Circuit {
    let mut b = Builder::new();
    let a: Vec<Wire> = (0..32).map(|_| b.input()).collect();
    let c: Vec<Wire> = (0..32).map(|_| b.input()).collect();
    let zero = b.constant(false);
    let mut acc = vec![zero; 64];
    for i in 0..32 {
        let mut row = vec![zero; 64];
        for j in 0..32 {
            row[i + j] = b.and(a[i], c[j]);
        }
        acc = b.add(&acc, &row);
    }
    b.finish(acc)
}

/// BabyBear multiply cost model, from the circuits above:
/// - one 32x32->64 schoolbook multiply (`mul64_circuit`, counted),
/// - Fermat-style reduction for p = 2^31 - 2^27 + 1 counted as two
///   32-bit add/sub corrections (bounded by `babybear_add_circuit`).
/// This models mul cost without building a full divider; the report
/// flags it as an upper-bound-style count.
pub fn babybear_mul_and(mul64_and: usize, bb_add_and: usize) -> usize {
    mul64_and + 2 * bb_add_and
}

/// Degree-5 binomial extension multiply: 25 base muls + 20 base adds
/// (schoolbook; Karatsuba-style variants trade muls for adds and stay
/// within ~2x, covered by the sensitivity range in the report).
pub fn ext5_mul_and(bb_mul_and: usize, bb_add_and: usize) -> usize {
    25 * bb_mul_and + 20 * bb_add_and
}
pub fn ext5_add_and(bb_add_and: usize) -> usize {
    5 * bb_add_and
}

/// GF(2^128) carry-less schoolbook multiply: 128*128 AND for partial
/// products; all sums/reduction are XOR (free). Tower-field
/// implementations (as in ePrint 2026/2877) do much better; this is the
/// naive upper bound, included so the gap is explicit.
pub fn gf2_128_mul_and_naive() -> usize {
    128 * 128
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{bits_to_u32_le, u32_bits_le};

    #[test]
    fn babybear_add_matches_arithmetic() {
        let circuit = babybear_add_circuit();
        for &(x, y) in &[(0u32, 0u32), (1, 2), (BABYBEAR_P - 1, 1), (BABYBEAR_P - 1, BABYBEAR_P - 1), (12345, 67890)] {
            let mut free: Vec<bool> = Vec::new();
            free.extend_from_slice(&u32_bits_le(x)[..31]);
            free.extend_from_slice(&u32_bits_le(y)[..31]);
            let out = circuit.eval_plain(&circuit.full_inputs(&free));
            let mut padded = out.clone();
            padded.push(false);
            assert_eq!(bits_to_u32_le(&padded), ((x as u64 + y as u64) % BABYBEAR_P as u64) as u32);
        }
    }

    #[test]
    fn mul64_matches_arithmetic() {
        let circuit = mul64_circuit();
        for &(x, y) in &[(0u32, 5u32), (3, 7), (0xffff_ffff, 2), (0x1234_5678, 0x9abc_def0)] {
            let mut free: Vec<bool> = Vec::new();
            free.extend_from_slice(&u32_bits_le(x));
            free.extend_from_slice(&u32_bits_le(y));
            let out = circuit.eval_plain(&circuit.full_inputs(&free));
            let lo = bits_to_u32_le(&out[..32]) as u64;
            let hi = bits_to_u32_le(&out[32..]) as u64;
            assert_eq!((hi << 32) | lo, x as u64 * y as u64);
        }
    }
}
