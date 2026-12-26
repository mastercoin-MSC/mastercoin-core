//! Phase 2B-2 recursive STARK primitive: exact in-circuit arithmetic over
//! `Challenge = BinomialExtensionField<BabyBear, 5>` (irreducible binomial
//! `X^5 - 2`, matching `p3-baby-bear = "=0.8.0"` `BinomialExtensionData<5>::W = 2`).
//!
//! Every constraint stays strictly degree 2 (or degree 3 when gated by a
//! schedule selector), keeping outer recursive verifier AIRs within the
//! 8-quotient-chunk hiding PCS budget.

use crate::config::{Challenge, Val};
use p3_air::AirBuilder;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};

/// Extension degree of `Challenge` over `BabyBear`.
pub const EXT5_DEGREE: usize = 5;

/// Binomial non-residue `W = 2` in `F_p[X] / (X^5 - 2)` (`p3-baby-bear =0.8.0`).
pub const EXT5_W: u32 = 2;

/// Extract the 5 canonical `BabyBear` basis coefficients of a `Challenge`.
pub fn challenge_to_basis(x: &Challenge) -> [Val; EXT5_DEGREE] {
    let s = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(x);
    core::array::from_fn(|i| s[i])
}

/// Reconstruct a `Challenge` from 5 `BabyBear` basis coefficients.
pub fn basis_to_challenge(c: [Val; EXT5_DEGREE]) -> Challenge {
    <Challenge as BasedVectorSpace<Val>>::from_basis_coefficients_fn(|i| c[i])
}

/// In-circuit `F_{p^5}` addition (degree = max(deg(a), deg(b))).
pub fn ext5_add<E: PrimeCharacteristicRing + Clone>(a: &[E; 5], b: &[E; 5]) -> [E; 5] {
    core::array::from_fn(|i| a[i].clone() + b[i].clone())
}

/// In-circuit `F_{p^5}` subtraction (degree = max(deg(a), deg(b))).
pub fn ext5_sub<E: PrimeCharacteristicRing + Clone>(a: &[E; 5], b: &[E; 5]) -> [E; 5] {
    core::array::from_fn(|i| a[i].clone() - b[i].clone())
}

/// In-circuit multiplication by a base-field expression (degree = deg(a) + deg(s)).
pub fn ext5_scale_base<E: PrimeCharacteristicRing + Clone>(a: &[E; 5], s: &E) -> [E; 5] {
    core::array::from_fn(|i| a[i].clone() * s.clone())
}

/// In-circuit `F_{p^5}` multiplication modulo `X^5 - 2` (degree = deg(a) + deg(b)):
/// `c_k = sum_{i+j=k} a_i * b_j + 2 * sum_{i+j=k+5} a_i * b_j`.
pub fn ext5_mul<E: PrimeCharacteristicRing + Clone>(a: &[E; 5], b: &[E; 5]) -> [E; 5] {
    let two = E::from_u32(EXT5_W);
    let mut out: [E; 5] = core::array::from_fn(|_| E::ZERO);
    for i in 0..5 {
        for j in 0..5 {
            let prod = a[i].clone() * b[j].clone();
            if i + j < 5 {
                out[i + j] += prod;
            } else {
                out[i + j - 5] += two.clone() * prod;
            }
        }
    }
    out
}

/// Assert `a == b` in `F_{p^5}` gated by `selector` (degree = deg(sel) + max(deg(a), deg(b))).
pub fn ext5_assert_eq_gated<AB: AirBuilder>(
    builder: &mut AB,
    selector: AB::Expr,
    a: &[AB::Expr; 5],
    b: &[AB::Expr; 5],
) {
    for i in 0..5 {
        builder.assert_zero(selector.clone() * (a[i].clone() - b[i].clone()));
    }
}

/// Assert `a * a_inv == 1` in `F_{p^5}` gated by `selector` (degree = deg(sel) + deg(a) + deg(a_inv)).
/// For witness columns (`deg = 1`) and a periodic selector (`deg = 1`), total degree is **3**.
pub fn ext5_assert_inv_gated<AB: AirBuilder>(
    builder: &mut AB,
    selector: AB::Expr,
    a: &[AB::Expr; 5],
    a_inv: &[AB::Expr; 5],
) {
    let prod = ext5_mul(a, a_inv);
    let one: [AB::Expr; 5] = [
        AB::Expr::ONE,
        AB::Expr::ZERO,
        AB::Expr::ZERO,
        AB::Expr::ZERO,
        AB::Expr::ZERO,
    ];
    ext5_assert_eq_gated(builder, selector, &prod, &one);
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::Field;

    #[test]
    fn ext5_mul_and_inv_match_plonky3_challenge_field_exactly() {
        let samples = [
            [Val::new(1), Val::new(2), Val::new(3), Val::new(4), Val::new(5)],
            [
                Val::new(999_983),
                Val::new(1_234_567),
                Val::new(42),
                Val::new(2_013_265_920),
                Val::new(777),
            ],
            [Val::new(0), Val::new(0), Val::new(0), Val::new(0), Val::new(1)],
        ];
        for a_arr in &samples {
            for b_arr in &samples {
                let a = basis_to_challenge(*a_arr);
                let b = basis_to_challenge(*b_arr);
                let expected = challenge_to_basis(&(a * b));
                let got = ext5_mul(a_arr, b_arr);
                assert_eq!(got, expected, "ext5_mul must match BinomialExtensionField<5> with W=2");

                let a_inv = challenge_to_basis(&a.inverse());
                let prod = ext5_mul(a_arr, &a_inv);
                assert_eq!(prod, [Val::ONE, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO]);
            }
        }
    }
}
