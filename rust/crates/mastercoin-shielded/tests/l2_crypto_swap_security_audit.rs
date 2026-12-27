//! Adversarial regression tests for the L2 shielded crypto & swap-lock audit.
//! Each test maps to a concrete finding in swap_lock / pq_kem / subaddress /
//! triptych / bulletproofs / surjection / timing / secp256k1 / zeroize.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mastercoin_shielded::bulletproofs::{
    prove_bulletproof_64, prove_bulletproof_64_with_base, verify_bulletproof_64,
    verify_bulletproof_64_with_base,
};
use mastercoin_shielded::secp256k1::{
    asset_generator, hash_scalar, mul_g, mul_g_ct, pedersen_commit_asset, point_add, point_sub,
    scalar_mul, AffinePoint, Fe, Scalar, N, P,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded::{
    prove_schnorr, verify_ring_spend, verify_schnorr, RingProof, SchnorrProof,
};
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, verify_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, SubaddressIndex, SubaddressWallet,
};
use mastercoin_shielded::surjection::{
    prove_asset_surjection, verify_asset_surjection, AssetSurjectionProof,
};
use mastercoin_shielded::swap_lock::{
    prove_transfer_m2_adaptor, verify_shielded_adaptor_lock, ShieldedAdaptorLockM2,
};
use mastercoin_shielded::timing::{
    drain_and_shed_overload, jitter_delay_ms, read_http_request_with_deadline, HttpReadOutcome,
};

// ---------------------------------------------------------------------------
// Finding: Scalar Debug printed raw secret limbs (secp256k1.rs derived Debug)
// ---------------------------------------------------------------------------
#[test]
fn scalar_debug_is_redacted() {
    let s = Scalar::from_u64(0xdead_beef_cafe_f00d);
    let dbg = format!("{:?}", s);
    assert_eq!(dbg, "Scalar([redacted])", "Scalar Debug must not print limbs: {dbg}");
    assert!(!dbg.contains("3735928559"));
}

// ---------------------------------------------------------------------------
// Finding: DecryptedSubaddressNote Debug printed total_blinding + memo
// ---------------------------------------------------------------------------
#[test]
fn decrypted_subaddress_note_debug_is_redacted() {
    let mut wallet = SubaddressWallet::from_seed(&[0x42; 32]).unwrap();
    let addr = wallet.subaddress(SubaddressIndex::new(0, 1)).unwrap();
    let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
    let (note_pk, env) =
        encrypt_subaddress_note_envelope(&addr, 3, 250_000, bl, b"invoice-secret-42").unwrap();
    let mut view = wallet.export_view_key().unwrap();
    let note = view.try_decrypt_note(&note_pk, &env).expect("decrypt");
    assert_eq!(note.total_blinding, [0x33; 32]);
    let dbg = format!("{:?}", note);
    assert!(dbg.contains("[redacted]"), "blinding must be redacted: {dbg}");
    assert!(!dbg.contains("51, 51"), "blinding bytes leaked in Debug: {dbg}");
    assert!(!dbg.contains("invoice-secret"), "memo leaked in Debug: {dbg}");
}

// ---------------------------------------------------------------------------
// Finding: sparse high subaddress payment forced unbounded gap backfill (DoS)
// ---------------------------------------------------------------------------
#[test]
fn sparse_subaddress_gap_expansion_is_bounded() {
    let mut wallet = SubaddressWallet::from_seed(&[0x77; 32]).unwrap();
    let addr_far = wallet.subaddress(SubaddressIndex::new(0, 5_000)).unwrap();
    let before = wallet.registered_subaddress_count();
    let bl = Scalar::from_be_bytes_exact(&[0x21; 32]).unwrap();
    let (note_pk, env) =
        encrypt_subaddress_note_envelope(&addr_far, 3, 100, bl, b"far").unwrap();
    let comm = pedersen_commit_asset(100, bl, 3).to_bytes();
    let owned = wallet
        .scan_pool_note(0, &comm, &note_pk, &env, &std::collections::BTreeSet::new())
        .expect("far payment must scan");
    assert_eq!(owned.subaddress, SubaddressIndex::new(0, 5_000));
    let after = wallet.registered_subaddress_count();
    assert!(
        after <= before + 32,
        "gap expansion registered {} entries for one payment (before={before}, after={after})",
        after - before
    );
}

// ---------------------------------------------------------------------------
// Finding: jitter_delay_ms(u64::MAX) panicked (div-by-zero / overflow)
// ---------------------------------------------------------------------------
#[test]
fn jitter_delay_max_bound_does_not_panic() {
    let a = jitter_delay_ms(u64::MAX, 42);
    let b = jitter_delay_ms(u64::MAX, 42);
    assert_eq!(a, b, "jitter must be deterministic for a fixed seed");
    assert_eq!(jitter_delay_ms(0, 42), 0);
    assert!(jitter_delay_ms(10, 42) <= 10);
}

// ---------------------------------------------------------------------------
// Finding: read_http_request_with_deadline panicked on huge timeouts
// ---------------------------------------------------------------------------
#[test]
fn http_read_with_max_timeouts_does_not_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client_thread = std::thread::spawn(move || {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /v2/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    let (mut server, _) = listener.accept().unwrap();
    let outcome = read_http_request_with_deadline(
        &mut server,
        Duration::MAX,
        Duration::MAX,
        1024,
    );
    match outcome {
        HttpReadOutcome::Ok { headers, body } => {
            assert!(headers.contains("/v2/status"), "{headers}");
            assert!(body.is_empty());
        }
        other => panic!("expected Ok outcome, got {other:?}"),
    }
    client_thread.join().unwrap();
}

#[test]
fn drain_and_shed_with_max_pad_does_not_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let stop = AtomicBool::new(true);
    assert!(stop.load(Ordering::Acquire));
    drain_and_shed_overload(&mut server, "", u64::MAX, &stop);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 512];
    let n = client.read(&mut buf).unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(resp.contains("503"), "expected 503 shed response, got: {resp}");
}

// ---------------------------------------------------------------------------
// Finding: non-canonical (>= N / >= P) scalars/points aliased canonical ones
// ---------------------------------------------------------------------------
#[test]
fn scalar_and_point_canonicality_gates() {
    // Point with x replaced by 1 + P (same residue mod P) must not be on
    // curve, even though the honest point (1, sqrt(8)) is.
    let x_one = Fe::from_u64(1);
    let y_sq = x_one.sq().mul(x_one).add(Fe::from_u64(7));
    let y = y_sq.sqrt().expect("y^2 = 8 has a root mod P");
    let honest = AffinePoint {
        x: x_one,
        y,
        infinity: false,
    };
    assert!(honest.is_on_curve(), "honest (1, sqrt(8)) point");
    let aliased = AffinePoint {
        x: Fe([P[0] + 1, P[1], P[2], P[3]]),
        y,
        infinity: false,
    };
    assert!(
        !aliased.is_on_curve(),
        "non-canonical (x + P) point must be rejected by is_on_curve"
    );
    assert!(AffinePoint::G.is_on_curve());
}

#[test]
fn surjection_verifier_rejects_noncanonical_aliased_response() {
    use mastercoin_shielded::surjection::{surjection_assets_digest, SURJECTION_CHALLENGE_DOMAIN};

    // Hand-rolled AOS prover with a chosen small non-secret response (5),
    // so that the alias N + 5 is representable in 256 bits.
    let allowed: [u32; 3] = [1, 2, 3];
    let secret_pos = 1usize;
    let r_a = Scalar::from_u64(12_345);
    let tag = point_add(asset_generator(2), mul_g(r_a));
    let ctx: &[u8] = b"alias-test-context";
    let assets_digest = surjection_assets_digest(&allowed);
    let tag_bytes = tag.to_bytes();
    let alpha = Scalar::from_u64(999);
    let mut challenges = vec![Scalar::ZERO; 3];
    let mut responses = vec![Scalar::ZERO; 3];
    let next = (secret_pos + 1) % 3;
    challenges[next] = hash_scalar(
        SURJECTION_CHALLENGE_DOMAIN,
        &[
            ctx,
            &assets_digest,
            &(secret_pos as u16).to_be_bytes(),
            &tag_bytes,
            &mul_g(alpha).to_bytes(),
        ],
    );
    let mut idx = next;
    while idx != secret_pos {
        let s_i = Scalar::from_u64(5);
        responses[idx] = s_i;
        let diff = point_sub(tag, asset_generator(allowed[idx]));
        let l_i = point_add(mul_g(s_i), scalar_mul(challenges[idx], diff));
        let next_i = (idx + 1) % 3;
        challenges[next_i] = hash_scalar(
            SURJECTION_CHALLENGE_DOMAIN,
            &[
                ctx,
                &assets_digest,
                &(idx as u16).to_be_bytes(),
                &tag_bytes,
                &l_i.to_bytes(),
            ],
        );
        idx = next_i;
    }
    responses[secret_pos] = alpha.sub(challenges[secret_pos].mul(r_a));
    let proof = AssetSurjectionProof {
        c0: challenges[0],
        responses: responses.clone(),
    };
    assert!(verify_asset_surjection(&allowed, tag, ctx, &proof), "honest proof");
    // Also confirm production prover/verifier parity on this tag.
    let prod = prove_asset_surjection(&allowed, secret_pos, r_a, tag, ctx).unwrap();
    assert!(verify_asset_surjection(&allowed, tag, ctx, &prod));

    let mut aliased = proof.clone();
    let n_plus_5 = Scalar([N[0] + 5, N[1], N[2], N[3]]);
    aliased.responses[next] = n_plus_5;
    assert!(
        !verify_asset_surjection(&allowed, tag, ctx, &aliased),
        "response N + 5 must not alias 5 in the verifier"
    );
}

#[test]
fn surjection_v3_blocks_frozen_heart_cyclic_shift_and_duplicate_forgeries() {
    let allowed: [u32; 3] = [1, 31, 42];
    let r_a = Scalar::from_u64(777_777);
    let tag = point_add(asset_generator(31), mul_g(r_a));
    let ctx: &[u8] = b"frozen-heart-surjection-test";

    let honest = prove_asset_surjection(&allowed, 1, r_a, tag, ctx).expect("honest prove");
    assert!(verify_asset_surjection(&allowed, tag, ctx, &honest));

    // 1. Cyclic shift forgery: rotating allowed_asset_ids and responses with the
    //    shifted challenge previously verified under v2 (which omitted assets_digest
    //    and ring index i from the challenge hash). Under v3 it MUST be rejected.
    let shifted_allowed: [u32; 3] = [31, 42, 1];
    let shifted_responses = vec![
        honest.responses[1],
        honest.responses[2],
        honest.responses[0],
    ];
    // Recompute what c_1 was in the original ring as candidate c0 for shifted ring.
    let diff0 = point_sub(tag, asset_generator(allowed[0]));
    let l0 = point_add(mul_g(honest.responses[0]), scalar_mul(honest.c0, diff0));
    let c1_orig = hash_scalar(
        mastercoin_shielded::surjection::SURJECTION_CHALLENGE_DOMAIN,
        &[
            ctx,
            &mastercoin_shielded::surjection::surjection_assets_digest(&allowed),
            &0u16.to_be_bytes(),
            &tag.to_bytes(),
            &l0.to_bytes(),
        ],
    );
    let shifted_proof = AssetSurjectionProof {
        c0: c1_orig,
        responses: shifted_responses,
    };
    assert!(
        !verify_asset_surjection(&shifted_allowed, tag, ctx, &shifted_proof),
        "cyclic-shifted surjection proof MUST fail under v3"
    );

    // 2. Duplicate-asset repetition forgery: allowed_asset_ids with duplicates
    //    MUST be rejected by both prover and verifier.
    let dup_allowed: [u32; 3] = [1, 31, 31];
    assert!(
        prove_asset_surjection(&dup_allowed, 1, r_a, tag, ctx).is_err(),
        "prover must reject duplicate allowed_asset_ids"
    );
    assert!(
        !verify_asset_surjection(&dup_allowed, tag, ctx, &honest),
        "verifier must reject duplicate allowed_asset_ids"
    );
}

#[test]
fn hash_to_curve_ct_matches_reference_across_100_inputs() {
    use mastercoin_shielded::secp256k1::{hash_to_curve, hash_to_curve_ct};

    for i in 0u32..100 {
        let pt_ref = hash_to_curve(b"Mastercoin:AssetGen:v1", &i.to_be_bytes());
        let pt_ct = hash_to_curve_ct(b"Mastercoin:AssetGen:v1", &i.to_be_bytes());
        assert_eq!(pt_ct, pt_ref, "hash_to_curve_ct mismatch on asset_id {i}");
        assert!(pt_ct.is_on_curve());
        assert!(!pt_ct.y.is_odd());
    }
    let pk = mul_g_ct(Scalar::from_u64(0x1337_cafe));
    assert_eq!(
        hash_to_curve_ct(b"Mastercoin:Nullifier:Hp:v1", &pk.to_bytes()),
        hash_to_curve(b"Mastercoin:Nullifier:Hp:v1", &pk.to_bytes())
    );
}

// ---------------------------------------------------------------------------
// Finding: Bulletproof *_with_base accepted the generator G as value base
// ---------------------------------------------------------------------------
#[test]
fn bulletproof_verifier_rejects_generator_as_value_base() {
    let ctx: &[u8] = b"bp-base-test";
    let gamma = Scalar::from_u64(777);
    let commit_g = point_add(scalar_mul(Scalar::from_u64(5), AffinePoint::G), mul_g(gamma));
    let proof_g = prove_bulletproof_64_with_base(5, gamma, AffinePoint::G, ctx);
    assert!(
        !verify_bulletproof_64_with_base(commit_g, AffinePoint::G, &proof_g, ctx),
        "range proof with value base G (known DL) must be rejected"
    );
    // B3: -G also has trivial known discrete log (N - 1) and must be rejected.
    let neg_g = AffinePoint::G.neg();
    let commit_neg_g = point_add(scalar_mul(Scalar::from_u64(5), neg_g), mul_g(gamma));
    let proof_neg_g = prove_bulletproof_64_with_base(5, gamma, neg_g, ctx);
    assert!(
        !verify_bulletproof_64_with_base(commit_neg_g, neg_g, &proof_neg_g, ctx),
        "B3: range proof with value base -G (known DL N-1) must be rejected"
    );
    // Honest Pedersen-H base still verifies.
    let commit_h = {
        let p = prove_bulletproof_64(5, gamma, ctx);
        assert!(verify_bulletproof_64(
            point_add(
                scalar_mul(
                    Scalar::from_u64(5),
                    mastercoin_shielded::secp256k1::generator_h(),
                ),
                mul_g(gamma),
            ),
            &p,
            ctx,
        ));
        p
    };
    let _ = commit_h;
}

// ---------------------------------------------------------------------------
// Swap-lock fixtures
// ---------------------------------------------------------------------------
fn build_pool() -> (Vec<(AffinePoint, AffinePoint)>, DecoyInputWitnessM2, [u8; 32], [u32; 2], u64) {
    let pool_id = sha256(b"audit-swap-pool");
    let assets = [1u32, 31u32];
    let amt = 1000u64;
    let sk = Scalar::from_u64(0xA0_001);
    let pk = mul_g_ct(sk);
    let bl = Scalar::from_u64(0xB0_001);
    let mut notes = Vec::new();
    for i in 0..8u64 {
        if i == 3 {
            notes.push((pedersen_commit_asset(amt, bl, 1), pk));
        } else {
            notes.push((
                pedersen_commit_asset(100 + i, Scalar::from_u64(0xC0_000 + i), 1),
                mul_g_ct(Scalar::from_u64(0xD0_000 + i)),
            ));
        }
    }
    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3, 4, 5, 6, 7],
        secret_pos_in_ring: 3,
        amount: amt,
        asset_id: 1,
        blinding: bl,
        note_sk: sk,
    };
    (notes, witness, pool_id, assets, amt)
}

fn out_spec(amount: u64, note_pk: [u8; 33]) -> BlindedOutputSpecM2 {
    BlindedOutputSpecM2 {
        amount,
        asset_id: 1,
        note_pk,
        envelope_bytes: vec![7u8; 32],
        r_a: None,
        r_v: None,
    }
}

fn build_lock(claim_specs: Vec<BlindedOutputSpecM2>) -> (Vec<(AffinePoint, AffinePoint)>, [u8; 32], [u32; 2], ShieldedAdaptorLockM2) {
    let (notes, witness, pool_id, assets, amt) = build_pool();
    let t = Scalar::from_u64(777);
    let t_pt = mul_g_ct(t);
    let (claim_tx, presig, _bl) = prove_transfer_m2_adaptor(
        &notes,
        pool_id,
        &assets,
        std::slice::from_ref(&witness),
        &claim_specs,
        &[],
        t_pt,
    )
    .expect("claim adaptor prove");
    let refund_specs = vec![out_spec(amt, mul_g_ct(Scalar::from_u64(0xE0_001)).to_bytes())];
    let (refund_tx, _bl2) = prove_transfer_m2(
        &notes,
        pool_id,
        &assets,
        std::slice::from_ref(&witness),
        &refund_specs,
        &[],
    )
    .expect("refund prove");
    let lock = ShieldedAdaptorLockM2::new(&notes, t_pt.to_bytes(), 10, presig, claim_tx, refund_tx)
        .expect("lock new");
    (notes, pool_id, assets, lock)
}

#[test]
fn swap_lock_honest_verifies_and_bad_swap_id_fails_before_proof_work() {
    let taker_pk = mul_g_ct(Scalar::from_u64(0xE0_002)).to_bytes();
    let (notes, pool_id, assets, lock) = build_lock(vec![out_spec(1000, taker_pk)]);
    verify_shielded_adaptor_lock(&notes, &pool_id, &assets, 8, &lock).expect("honest lock");

    // Corrupt BOTH swap_id and the refund balance proof: the cheap swap_id
    // rejection must win over expensive ZK verification.
    let mut bad = lock.clone();
    bad.swap_id[0] ^= 0xff;
    bad.refund_tx.balance_proof.s = bad.refund_tx.balance_proof.s.add(Scalar::ONE);
    let err = verify_shielded_adaptor_lock(&notes, &pool_id, &assets, 8, &bad)
        .expect_err("tampered lock must fail");
    assert!(
        err.contains("swap_id"),
        "expected cheap swap_id rejection, got: {err}"
    );
}

#[test]
fn swap_lock_rejects_duplicate_output_note_pk() {
    let dup_pk = mul_g_ct(Scalar::from_u64(0xE0_003)).to_bytes();
    let (_notes, pool_id, assets, lock) =
        build_lock(vec![out_spec(500, dup_pk), out_spec(500, dup_pk)]);
    let notes = build_pool().0;
    let err = verify_shielded_adaptor_lock(&notes, &pool_id, &assets, 8, &lock)
        .expect_err("duplicate note_pk outputs must be rejected");
    assert!(err.contains("duplicate"), "got: {err}");
}

#[test]
fn verify_transfer_m2_and_refund_branch_reject_duplicate_output_note_pk() {
    let (notes, witness, pool_id, assets, amt) = build_pool();
    let dup_pk = mul_g_ct(Scalar::from_u64(0xE0_004)).to_bytes();
    let dup_specs = vec![out_spec(amt / 2, dup_pk), out_spec(amt / 2, dup_pk)];
    let (dup_tx, _bl) = prove_transfer_m2(
        &notes,
        pool_id,
        &assets,
        std::slice::from_ref(&witness),
        &dup_specs,
        &[],
    )
    .expect("prove dup tx");
    let err = verify_transfer_m2(&notes, &pool_id, &assets, &dup_tx)
        .expect_err("B1: verify_transfer_m2 must reject duplicate output note_pk");
    assert!(err.contains("duplicate"), "got: {err}");

    // Also verify refund_tx with duplicate note_pk is rejected by verify_shielded_adaptor_lock.
    let t = Scalar::from_u64(888);
    let t_pt = mul_g_ct(t);
    let claim_specs = vec![out_spec(amt, mul_g_ct(Scalar::from_u64(0xE0_005)).to_bytes())];
    let (claim_tx, presig, _blc) = prove_transfer_m2_adaptor(
        &notes,
        pool_id,
        &assets,
        std::slice::from_ref(&witness),
        &claim_specs,
        &[],
        t_pt,
    )
    .expect("claim adaptor prove");
    let lock = ShieldedAdaptorLockM2::new(&notes, t_pt.to_bytes(), 10, presig, claim_tx, dup_tx)
        .expect("lock new");
    let lock_err = verify_shielded_adaptor_lock(&notes, &pool_id, &assets, 8, &lock)
        .expect_err("B1: refund_tx duplicate note_pk must be rejected");
    assert!(lock_err.contains("duplicate"), "got: {lock_err}");
}

#[test]
fn schnorr_and_ring_verifiers_reject_noncanonical_aliased_scalars() {
    // B2: verify_schnorr must reject non-canonical s = N + 5 even if algebraically matching R.
    let ctx = b"schnorr-canonical-b2";
    // For pub_pt = INFINITY (dr = 0), R = s * G, so R = 5 * G = (N + 5) * G!
    let r_pt = mul_g(Scalar::from_u64(5)).to_bytes();
    let honest = SchnorrProof {
        r_point: r_pt,
        s: Scalar::from_u64(5),
    };
    assert!(verify_schnorr(AffinePoint::INFINITY, &honest, ctx));
    let aliased = SchnorrProof {
        r_point: r_pt,
        s: Scalar([N[0] + 5, N[1], N[2], N[3]]),
    };
    assert!(
        !verify_schnorr(AffinePoint::INFINITY, &aliased, ctx),
        "B2: verify_schnorr must reject aliased scalar N + 5"
    );
    // Honest non-infinity Schnorr proof still verifies.
    let sk = Scalar::from_u64(0x12345);
    let p = prove_schnorr(sk, ctx);
    assert!(verify_schnorr(mul_g_ct(sk), &p, ctx));

    // B2: verify_ring_spend must reject non-canonical c0 and response scalar N + 5.
    let c_in = pedersen_commit_asset(100, Scalar::from_u64(1), 1);
    let p0 = mul_g_ct(Scalar::from_u64(2));
    let nf = mul_g_ct(Scalar::from_u64(3));
    let ring = vec![(c_in, p0)];
    let bad_ring_proof = RingProof {
        c0: Scalar([N[0] + 1, N[1], N[2], N[3]]),
        responses: vec![(Scalar::from_u64(1), Scalar::from_u64(1))],
    };
    assert!(
        !verify_ring_spend(&ring, c_in, nf, ctx, &bad_ring_proof),
        "B2: verify_ring_spend must reject non-canonical c0"
    );
    let bad_ring_resp = RingProof {
        c0: Scalar::from_u64(1),
        responses: vec![(Scalar([N[0] + 5, N[1], N[2], N[3]]), Scalar::from_u64(1))],
    };
    assert!(
        !verify_ring_spend(&ring, c_in, nf, ctx, &bad_ring_resp),
        "B2: verify_ring_spend must reject non-canonical response scalar"
    );
}
