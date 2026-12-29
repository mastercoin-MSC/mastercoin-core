//! Wave 4A 10x cryptographer hardening regression tests for `mastercoin-swap`
//! algebraic helpers (`dleq.rs` and `secp340.rs`).

use mastercoin_swap::dleq::map_secp_adaptor_secret_to_ed_scalar;
use mastercoin_swap::secp340::{
    bip340_adaptor_complete, bip340_adaptor_presign, ecdsa_verify_secp256k1, mul_g_ct,
    AffinePoint, Fe, Scalar,
};

#[test]
fn map_secp_adaptor_secret_to_ed_scalar_rejects_mid_range_non_dleq_scalars() {
    // 2^252 sits strictly between max_s (~2^250 + 2^192) and SECP_N - max_s,
    // so it can never be a valid cross-curve DLEQ witness or its secp256k1 negation.
    let mut mid_range = [0u8; 32];
    mid_range[0] = 0x10;
    assert_eq!(
        map_secp_adaptor_secret_to_ed_scalar(&mid_range),
        None,
        "mid-range scalar outside DLEQ witness bounds must fail closed"
    );

    // Valid small 192-bit witness still maps cleanly.
    let mut small = [0u8; 32];
    small[31] = 7;
    assert!(map_secp_adaptor_secret_to_ed_scalar(&small).is_some());
}

#[test]
fn bip340_adaptor_complete_rejects_mismatched_negated_t_flag() {
    let sk = Scalar::from_u64(0x1234_5678_9abc_def1);
    let t = Scalar::from_u64(0xfeed_face_cafe_babe);
    let t_pt = mul_g_ct(t);
    let msg = [0x5au8; 32];
    let aux = [0x11u8; 32];
    let mut pre = bip340_adaptor_presign(sk, t_pt, &msg, &aux).expect("presign");

    // Honest completion succeeds.
    assert!(bip340_adaptor_complete(&pre, t, t_pt).is_ok());

    // Flipping `negated_t` mismatches `r_eff.is_odd_y()` and MUST be rejected.
    pre.negated_t = !pre.negated_t;
    let err = bip340_adaptor_complete(&pre, t, t_pt)
        .expect_err("mismatched negated_t must fail closed");
    assert!(
        err.contains("negated_t parity mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn ecdsa_verify_secp256k1_rejects_off_curve_public_key() {
    let off_curve = AffinePoint {
        x: Fe::ONE,
        y: Fe::ONE, // 1^2 = 1 != 1^3 + 7 = 8
        infinity: false,
    };
    assert!(!off_curve.is_on_curve());
    let msg = [0x33u8; 32];
    let r = [0x01u8; 32];
    let s = [0x02u8; 32];
    assert!(
        !ecdsa_verify_secp256k1(off_curve, &msg, &r, &s),
        "off-curve public key must be rejected"
    );
}
