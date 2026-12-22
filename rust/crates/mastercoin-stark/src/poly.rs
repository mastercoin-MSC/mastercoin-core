//! Small dense polynomial arithmetic over `BabyBear`, coefficients
//! low-degree-first. Sizes in this crate are tiny (trace degree
//! `< 128`, LDE `2048`), so naive `O(n^2)` algorithms are used
//! throughout; correctness over speed, no NTT machinery to audit.

use crate::field::BabyBear;

pub type Poly = Vec<BabyBear>;

pub fn zeros(n: usize) -> Poly {
    vec![BabyBear::ZERO; n]
}

pub fn eval(poly: &[BabyBear], x: BabyBear) -> BabyBear {
    let mut acc = BabyBear::ZERO;
    for c in poly.iter().rev() {
        acc = acc * x + *c;
    }
    acc
}

/// Interpolate the unique degree-`< n` polynomial through
/// `(xs[i], ys[i])`. `xs` must be distinct. `O(n^2)` via the master
/// polynomial and synthetic division (same algorithm as the Python
/// prototype this crate was validated against).
pub fn interpolate(xs: &[BabyBear], ys: &[BabyBear]) -> Poly {
    let n = xs.len();
    debug_assert_eq!(n, ys.len());
    if n == 0 {
        return Vec::new();
    }
    // master = prod (X - xs[i]), coefficients low-first, length n+1.
    let mut master = vec![BabyBear::ONE];
    for x in xs.iter() {
        let mut next = zeros(master.len() + 1);
        for (i, c) in master.iter().enumerate() {
            next[i] = next[i] - *x * *c;
            next[i + 1] = next[i + 1] + *c;
        }
        master = next;
    }
    let mut res = zeros(n);
    for i in 0..n {
        // q = master / (X - xs[i]) by synthetic division.
        let mut q = zeros(n);
        let mut acc = BabyBear::ZERO;
        for k in (1..=n).rev() {
            acc = master[k] + xs[i] * acc;
            q[k - 1] = acc;
        }
        let scale = ys[i] * eval(&q, xs[i]).inv();
        for k in 0..n {
            res[k] = res[k] + scale * q[k];
        }
    }
    res
}

/// Synthetic division by `(X - a)`: returns `(quotient, f(a))` where
/// `f(X) - f(a) = (X - a) * quotient(X)` (the DEEP quotient).
pub fn synth_div(poly: &[BabyBear], a: BabyBear) -> (Poly, BabyBear) {
    let n = poly.len();
    if n == 0 {
        return (Vec::new(), BabyBear::ZERO);
    }
    let mut q = zeros(n - 1);
    let mut acc = BabyBear::ZERO;
    for k in (1..n).rev() {
        acc = poly[k] + a * acc;
        q[k - 1] = acc;
    }
    let rem = poly[0] + a * acc;
    (q, rem)
}

/// `acc += scale * poly`, growing `acc` if needed.
pub fn add_scaled(acc: &mut Poly, poly: &[BabyBear], scale: BabyBear) {
    if acc.len() < poly.len() {
        acc.resize(poly.len(), BabyBear::ZERO);
    }
    for (i, c) in poly.iter().enumerate() {
        acc[i] = acc[i] + scale * *c;
    }
}

/// All `n` Lagrange basis values `L_i(z)` for the trace domain
/// `H = {omega^i}` at a point `z` outside `H`:
/// `L_i(z) = omega^i * (z^n - 1) / (n * (z - omega^i))`.
pub fn lagrange_all(z: BabyBear, h: &[BabyBear]) -> Vec<BabyBear> {
    let n = h.len();
    let zn = z.pow(n as u64) - BabyBear::ONE;
    let n_inv = BabyBear::new(n as u32).inv();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(h[i] * zn * n_inv * (z - h[i]).inv());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolate_eval_roundtrip() {
        let h = BabyBear::subgroup(64);
        let ys: Vec<BabyBear> = (0..64u32).map(|i| BabyBear::new(i * i + 7)).collect();
        let coeffs = interpolate(&h, &ys);
        for i in 0..64 {
            assert_eq!(eval(&coeffs, h[i]), ys[i]);
        }
        let z = BabyBear::new(987_654);
        let lag = lagrange_all(z, &h);
        let mut via_basis = BabyBear::ZERO;
        for i in 0..64 {
            via_basis = via_basis + ys[i] * lag[i];
        }
        assert_eq!(eval(&coeffs, z), via_basis);
        let (q, rem) = synth_div(&coeffs, z);
        assert_eq!(rem, eval(&coeffs, z));
        let x = BabyBear::new(555);
        assert_eq!(eval(&coeffs, x) - rem, (x - z) * eval(&q, x));
    }
}
