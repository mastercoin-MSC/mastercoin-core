//! No-gameable-leg criteria for the aggregated-internal-key claim and the
//! dual-key CSV refund (PR #712 refund line, on top of #711's P2SH leg):
//! neither party alone can spend the Taproot key path, completion reveals
//! `t` to the maker, and the refund leaf needs both refund signatures.

use mastercoin_swap::omni_leg::OmniPropertyLeg;
use mastercoin_swap::secp340::{
    agg_internal_xonly, bip340_adaptor_complete_agg_internal, bip340_adaptor_extract_agg_internal,
    bip340_adaptor_presign_agg_internal, bip340_adaptor_preverify_agg_internal, bip340_sign,
    bip340_verify, mul_g_ct, taproot_tweak_seckey, Bip340AdaptorPreSig, Scalar,
};
use mastercoin_swap::swap_leg::SwapLeg;
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::OutPoint;

fn sk(label: &[u8]) -> Scalar {
    Scalar::from_be_bytes_mod_n(&sha256(label))
}

#[test]
fn scalar_inv_inverts_and_rejects_zero() {
    assert!(Scalar::from_be_bytes_exact(&[0u8; 32]).unwrap().inv().is_none());
    for label in [&b"inv-a"[..], b"inv-b", b"inv-c"] {
        let a = sk(label);
        assert_eq!(a.mul(a.inv().expect("nonzero invertible")), Scalar::ONE);
    }
}

#[test]
fn agg_internal_claim_is_not_gameable_by_either_party_alone() {
    let maker_internal_sk = sk(b"agg-maker-internal");
    let maker_refund_sk = sk(b"agg-maker-refund");
    let taker_refund_sk = sk(b"agg-taker-refund");
    let mut saw_negated = false;
    let mut saw_plain = false;

    for i in 0u8..64 {
        let t = Scalar::from_be_bytes_mod_n(&sha256(&[b't', i]));
        let t_pt = mul_g_ct(t);
        let maker_xonly = mul_g_ct(maker_internal_sk).x_only_bytes();
        let agg_xonly = agg_internal_xonly(&maker_xonly, t_pt).expect("agg xonly");
        let desc = TaprootLockDescriptor::derive_dual_refund(
            TaprootNetwork::Signet,
            agg_xonly,
            mul_g_ct(maker_refund_sk).x_only_bytes(),
            mul_g_ct(taker_refund_sk).x_only_bytes(),
            144,
        )
        .expect("dual descriptor over aggregate internal key");
        let msg = sha256(b"agg-claim-sighash");
        let seed = sha256(&[b'n', i]);
        let pre = bip340_adaptor_presign_agg_internal(
            maker_internal_sk,
            t_pt,
            Some(&desc.merkle_root),
            &msg,
            &seed,
        )
        .expect("agg presign");

        // Pre-signature verifies only against this output key, point and msg.
        assert!(bip340_adaptor_preverify_agg_internal(&desc.output_xonly, t_pt, &msg, &pre));
        assert!(!bip340_adaptor_preverify_agg_internal(
            &desc.output_xonly,
            mul_g_ct(sk(b"agg-wrong-t")),
            &msg,
            &pre
        ));
        let mut bad_msg = msg;
        bad_msg[0] ^= 1;
        assert!(!bip340_adaptor_preverify_agg_internal(&desc.output_xonly, t_pt, &bad_msg, &pre));

        // Maker alone: the partial (r_x || s_partial) is not a valid signature,
        // and the maker-only tweaked secret keys a different output key.
        let mut maker_alone_sig = [0u8; 64];
        maker_alone_sig[0..32].copy_from_slice(&pre.r_compressed[1..33]);
        maker_alone_sig[32..64].copy_from_slice(&pre.s_hat);
        assert!(!bip340_verify(&desc.output_xonly, &msg, &maker_alone_sig));
        let (_maker_tweaked, maker_only_x) =
            taproot_tweak_seckey(maker_internal_sk, Some(&desc.merkle_root)).expect("tweak");
        assert_ne!(maker_only_x, desc.output_xonly);

        // Taker alone: completing with the wrong secret fails.
        assert!(bip340_adaptor_complete_agg_internal(
            &pre,
            sk(b"agg-wrong-t"),
            t_pt,
            &desc.output_xonly,
            &msg
        )
        .is_err());

        // Joint completion verifies and reveals exactly `t` to the maker.
        let sig = bip340_adaptor_complete_agg_internal(&pre, t, t_pt, &desc.output_xonly, &msg)
            .expect("agg complete");
        assert!(bip340_verify(&desc.output_xonly, &msg, &sig));
        let extracted =
            bip340_adaptor_extract_agg_internal(&pre, &sig, &desc.output_xonly, &msg)
                .expect("agg extract");
        assert_eq!(extracted, t);
        assert_eq!(mul_g_ct(extracted), t_pt);

        if pre.negated_t {
            saw_negated = true;
        } else {
            saw_plain = true;
        }
        if saw_negated && saw_plain {
            break;
        }
    }
    assert!(saw_negated && saw_plain, "both sigma parities must be covered");
}

#[test]
fn omni_dual_refund_requires_both_refund_signatures() {
    let internal_sk = sk(b"omni-dual-internal");
    let maker_refund_sk = sk(b"omni-dual-maker");
    let taker_refund_sk = sk(b"omni-dual-taker");
    let taker_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Signet,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        taker_xonly,
        144,
    )
    .expect("dual descriptor");
    let leg = OmniPropertyLeg {
        property_id: 1,
        property_amount: 100,
        descriptor: desc,
        funding_outpoint: OutPoint::from_display_hex(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0,
        )
        .unwrap(),
        funding_btc_sats: 100_000,
        funding_confirmations: 1,
        min_confs: 1,
        claim_dest_script_pubkey: vec![0x51, 0x20, 0x11],
        refund_dest_script_pubkey: vec![0x51, 0x20, 0x22],
        fee_sats: 500,
        adaptor_point: mul_g_ct(sk(b"omni-dual-t")),
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(maker_refund_sk),
        agg_internal_claim: false,
    };

    // Single-signature refund must fail closed on a dual descriptor.
    assert!(leg.build_refund().is_err());
    // A bad taker signature is rejected.
    assert!(leg.build_refund_dual(&taker_xonly, &[7u8; 64]).is_err());
    // The genuine taker signature plus the maker signature builds the refund.
    let sighash = leg.refund_sighash().expect("refund sighash");
    let aux = sha256(&sighash);
    let taker_sig = bip340_sign(taker_refund_sk, &sighash, &aux).expect("taker sign");
    assert!(leg.build_refund_dual(&taker_xonly, &taker_sig).is_ok());
}
