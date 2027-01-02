//! Red-team cryptographic & persistence invariant stress suite for `mastercoin-swap`.
//!
//! Exercises:
//! - Branchless `Fe::mul` and `Scalar::{add,sub,neg,mul,from_be_bytes_mod_n}` limb boundaries
//!   and algebraic ring identities.
//! - `scalar_mul_ct(k, P) == scalar_mul_public(k, P)` across edge scalars and points.
//! - Ed25519 low-order torsion & non-canonical `y >= p` rejection + full-proof byte-flip
//!   and cross-context replay refusals on `CrossCurveDLEQProof`.
//! - BIP-340 adaptor pre-signature malleation (every byte of `r_compressed`, `s_hat`, `msg`,
//!   plus `negated_t`).
//! - `SwapJournal::load` adversarial truncation at every byte offset, NUL injection, and
//!   invalid UTF-8 (must fail closed, never panic).
//! - `compute_evm_swap_id` domain separation across every single field.

use std::fs;

use mastercoin_swap::adapter::evm_rpc::{compute_evm_swap_id, EvmSwapTuple};
use mastercoin_swap::dleq::{
    ed_bytes_to_point, prove_cross_curve_dleq, verify_cross_curve_dleq, AdaptorSecret,
    REQUIRED_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, bip340_adaptor_preverify, mul_g_ct, point_add, scalar_mul_ct,
    scalar_mul_public, AffinePoint, Fe, Scalar, N,
};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn be_from_limbs(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

#[test]
fn redteam_branchless_scalar_and_field_ring_identities() {
    let n_be = be_from_limbs(N);
    let n_minus_1 = Scalar::from_be_bytes_exact(&be_from_limbs([
        N[0] - 1,
        N[1],
        N[2],
        N[3],
    ]))
    .expect("N-1 exact");
    let n_minus_2 = Scalar::from_be_bytes_exact(&be_from_limbs([
        N[0] - 2,
        N[1],
        N[2],
        N[3],
    ]))
    .expect("N-2 exact");

    // N reduces to 0, u256::MAX reduces to (2^256 - 1 - N) < N.
    assert_eq!(Scalar::from_be_bytes_mod_n(&n_be), Scalar::ZERO);
    let max_red = Scalar::from_be_bytes_mod_n(&[0xFF; 32]);
    assert_eq!(max_red.add(Scalar::ONE), Scalar::from_be_bytes_mod_n(&be_from_limbs([
        0x402D_A173_2FC9_BEBF,
        0x4551_2319_50B7_5FC4,
        1,
        0,
    ])));

    // (-1) * (-1) == 1 (mod N)
    assert_eq!(n_minus_1.mul(n_minus_1), Scalar::ONE);
    // (-1) + 1 == 0, 0 - 1 == N-1, -0 == 0
    assert_eq!(n_minus_1.add(Scalar::ONE), Scalar::ZERO);
    assert_eq!(Scalar::ZERO.sub(Scalar::ONE), n_minus_1);
    assert_eq!(Scalar::ZERO.neg(), Scalar::ZERO);
    assert_eq!(n_minus_1.neg(), Scalar::ONE);

    let boundary_scalars = [
        Scalar::ZERO,
        Scalar::ONE,
        Scalar::from_u64(2),
        n_minus_2,
        n_minus_1,
        Scalar::from_be_bytes_mod_n(&be_from_limbs([u64::MAX, 0, 0, 0])),
        Scalar::from_be_bytes_mod_n(&be_from_limbs([u64::MAX, u64::MAX, 0, 0])),
        Scalar::from_be_bytes_mod_n(&be_from_limbs([u64::MAX, u64::MAX, u64::MAX, 0])),
        Scalar::from_be_bytes_mod_n(&sha256(b"ring-test-a")),
        Scalar::from_be_bytes_mod_n(&sha256(b"ring-test-b")),
        Scalar::from_be_bytes_mod_n(&sha256(b"ring-test-c")),
    ];

    for &a in &boundary_scalars {
        assert_eq!(a.add(a.neg()), Scalar::ZERO);
        for &b in &boundary_scalars {
            assert_eq!(a.sub(b), a.add(b.neg()));
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(n_minus_1), a.neg());
        }
    }
    for tri in boundary_scalars.windows(3) {
        let (a, b, c) = (tri[0], tri[1], tri[2]);
        assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
    }

    // Field boundary checks (p - 1)^2 == 1 (mod p), p-1 + 1 == 0
    let p_minus_1 = Fe::ZERO.sub(Fe::ONE);
    assert_eq!(p_minus_1.mul(p_minus_1), Fe::ONE);
    assert_eq!(p_minus_1.add(Fe::ONE), Fe::ZERO);
    assert_eq!(p_minus_1.neg(), Fe::ONE);
    assert_eq!(Fe::ZERO.neg(), Fe::ZERO);
    let two = Fe::ONE.add(Fe::ONE);
    let four = two.add(two);
    let fifteen = four.add(four).add(four).add(two).add(Fe::ONE);
    let f_hi = Fe::ZERO.sub(fifteen);
    assert_eq!(f_hi.mul(f_hi).sub(f_hi.sq()), Fe::ZERO);
    // Double-check (P-1) * (P-2) == 2 mod P
    let p_minus_2 = p_minus_1.sub(Fe::ONE);
    assert_eq!(p_minus_1.mul(p_minus_2), two);
}

#[test]
fn redteam_scalar_mul_ct_matches_public_across_edge_points_and_scalars() {
    let n_minus_1 = Scalar::from_be_bytes_exact(&be_from_limbs([
        N[0] - 1,
        N[1],
        N[2],
        N[3],
    ]))
    .unwrap();
    let n_minus_2 = Scalar::from_be_bytes_exact(&be_from_limbs([
        N[0] - 2,
        N[1],
        N[2],
        N[3],
    ]))
    .unwrap();

    let scalars = [
        Scalar::ZERO,
        Scalar::ONE,
        Scalar::from_u64(2),
        Scalar::from_u64(3),
        n_minus_2,
        n_minus_1,
        Scalar::from_be_bytes_mod_n(&sha256(b"ct-vs-pub-1")),
        Scalar::from_be_bytes_mod_n(&sha256(b"ct-vs-pub-2")),
    ];
    let points = [
        AffinePoint::INFINITY,
        AffinePoint::G,
        point_add(AffinePoint::G, AffinePoint::G),
        AffinePoint::G.neg(),
    ];

    for &k in &scalars {
        for &p in &points {
            let ct = scalar_mul_ct(k, p);
            let pb = scalar_mul_public(k, p);
            assert_eq!(ct, pb, "scalar_mul_ct diverged from scalar_mul_public");
        }
    }
}

#[test]
fn redteam_ed25519_torsion_noncanonical_and_dleq_malleation_rejected() {
    // All 8 canonical low-order Ed25519 torsion points (RFC 8032 / ristretto specs).
    let torsion_hex = [
        "0100000000000000000000000000000000000000000000000000000000000000", // identity
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2 (0, -1)
        "0000000000000000000000000000000000000000000000000000000000000000", // order 4
        "0000000000000000000000000000000000000000000000000000000000000080", // order 4
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
    ];
    for h in torsion_hex {
        let bytes = hex::decode(h).unwrap();
        assert!(
            ed_bytes_to_point(&bytes).is_err(),
            "low-order Ed25519 torsion point must be rejected: {h}"
        );
    }

    // Non-canonical y == 2^255 - 19 (and y == 2^255 - 18) must be rejected.
    let noncanon_p = hex::decode("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
    let noncanon_p1 = hex::decode("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
    assert!(ed_bytes_to_point(&noncanon_p).is_err());
    assert!(ed_bytes_to_point(&noncanon_p1).is_err());

    // Honest proof verifies; context replay and single-byte flips across proof fields fail.
    let mut secret_be = [0u8; 32];
    let h = sha256(b"redteam-dleq-secret");
    secret_be[8..32].copy_from_slice(&h[..24]);
    let secret = AdaptorSecret::from_be_bytes(&secret_be).expect("valid 192-bit secret");
    let ctx = b"mastercoin-swap:redteam:dleq-ctx-1";
    let (t_secp, t_ed, proof) = prove_cross_curve_dleq(&secret, ctx, REQUIRED_DLEQ_ROUNDS).unwrap();
    assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, ctx));
    assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b"mastercoin-swap:redteam:dleq-ctx-2"));

    // Mutate round 0 & last round across r_secp, r_ed, and responses.
    for idx in [0usize, 63, REQUIRED_DLEQ_ROUNDS as usize - 1] {
        let mut p_secp = proof.clone();
        p_secp.r_secp[idx][32] ^= 0x01;
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p_secp, ctx));

        let mut p_ed = proof.clone();
        p_ed.r_ed[idx][0] ^= 0x01;
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p_ed, ctx));

        let mut p_resp = proof.clone();
        p_resp.responses[idx] = p_resp.responses[idx].add(U256::from_u64(1)).0;
        assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &p_resp, ctx));
    }
}

#[test]
fn redteam_bip340_adaptor_presig_byte_flip_malleation_rejected() {
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"redteam-bip340-sk"));
    let pk_xonly = mul_g_ct(sk).x_only_bytes();
    let t_sk = Scalar::from_be_bytes_mod_n(&sha256(b"redteam-bip340-t"));
    let t_pt = mul_g_ct(t_sk);
    let msg = sha256(b"redteam-bip340-msg");
    let seed = sha256(b"redteam-bip340-nonce");

    let pre = bip340_adaptor_presign(sk, t_pt, &msg, &seed).expect("presign");
    assert!(bip340_adaptor_preverify(&pk_xonly, t_pt, &msg, &pre));

    for i in 0..33 {
        let mut bad = pre.clone();
        bad.r_compressed[i] ^= 0x01;
        assert!(!bip340_adaptor_preverify(&pk_xonly, t_pt, &msg, &bad));
    }
    for i in 0..32 {
        let mut bad = pre.clone();
        bad.s_hat[i] ^= 0x01;
        assert!(!bip340_adaptor_preverify(&pk_xonly, t_pt, &msg, &bad));

        let mut bad_msg = msg;
        bad_msg[i] ^= 0x01;
        assert!(!bip340_adaptor_preverify(&pk_xonly, t_pt, &bad_msg, &pre));
    }
    let mut bad_neg = pre.clone();
    bad_neg.negated_t = !bad_neg.negated_t;
    assert!(!bip340_adaptor_preverify(&pk_xonly, t_pt, &msg, &bad_neg));
}

#[test]
fn redteam_swap_journal_truncation_nul_and_invalid_utf8_never_panic() {
    let dir = std::env::temp_dir().join(format!("mc-redteam-journal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).unwrap();
    let swap_id = sha256(b"redteam-journal-corrupt");
    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: [0x11; 32],
        btc_refund_xonly: [0x22; 32],
        btc_p2tr_address: "tb1pexample".to_string(),
        btc_output_xonly: [0x33; 32],
        xmr_lock_spend_pk: [0x44; 32],
        xmr_lock_view_pk: [0x55; 32],
        xmr_lock_address: "5Example".to_string(),
        t_secp: [0x02; 33],
        t_ed: [0x66; 32],
        claim_sighash: [0x77; 32],
        presig: None,
        btc_funding_txid: None,
        btc_funding_vout: None,
        btc_funding_sats: None,
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: None,
        xmr_restore_height: None,
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: None,
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets::default(),
        participant_token_hash: None,
    };
    journal.save(&rec).unwrap();
    let jpath = dir.join(format!("{}.json", hex::encode(&swap_id)));
    let raw = fs::read(&jpath).expect("read journal bytes");
    assert!(raw.len() > 200);

    // Every single prefix truncation 0..raw.len() must NEVER panic; all header
    // truncations (<= 200 bytes) must fail closed. (Full tail-truncation strict
    // JSON framing via `json_strict::parse_object` lands in PR #1225.)
    for cut in 0..raw.len() {
        fs::write(&jpath, &raw[..cut]).unwrap();
        let res = journal.load(&swap_id);
        if cut <= 200 {
            assert!(
                res.is_err(),
                "header-truncated journal at byte {cut}/{} must fail closed",
                raw.len()
            );
        }
    }

    // NUL byte injection must never panic, and invalid UTF-8 must fail closed.
    let mut nul_injected = raw.clone();
    nul_injected.insert(raw.len() / 2, 0x00);
    fs::write(&jpath, &nul_injected).unwrap();
    let _ = journal.load(&swap_id);

    let mut bad_utf8 = raw.clone();
    bad_utf8.insert(raw.len() / 2, 0xFF);
    fs::write(&jpath, &bad_utf8).unwrap();
    assert!(journal.load(&swap_id).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redteam_evm_swap_id_binds_every_single_field() {
    let escrow = [0x10; 20];
    let base = EvmSwapTuple {
        depositor: [0x01; 20],
        recipient: [0x02; 20],
        asset: [0x03; 20],
        amount: 1_000_000,
        claim_commitment: [0x04; 20],
        refund_commitment: [0x05; 20],
        t0: 1_800_000_000,
        t1: 1_800_003_600,
        nonce: 7,
    };
    let id_base = compute_evm_swap_id(421614, &escrow, &base);
    assert_ne!(id_base, compute_evm_swap_id(11155111, &escrow, &base));
    let mut escrow2 = escrow;
    escrow2[19] ^= 1;
    assert_ne!(id_base, compute_evm_swap_id(421614, &escrow2, &base));

    macro_rules! check_diff {
        ($field:ident, $val:expr) => {{
            let mut m = base.clone();
            m.$field = $val;
            assert_ne!(
                id_base,
                compute_evm_swap_id(421614, &escrow, &m),
                "swapId failed to bind field {}",
                stringify!($field)
            );
        }};
    }
    check_diff!(depositor, [0x11; 20]);
    check_diff!(recipient, [0x12; 20]);
    check_diff!(asset, [0x13; 20]);
    check_diff!(amount, 1_000_001);
    check_diff!(claim_commitment, [0x14; 20]);
    check_diff!(refund_commitment, [0x15; 20]);
    check_diff!(t0, 1_800_000_001);
    check_diff!(t1, 1_800_003_601);
    check_diff!(nonce, 8);
}
