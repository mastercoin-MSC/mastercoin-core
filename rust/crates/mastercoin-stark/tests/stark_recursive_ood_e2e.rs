//! Phase 2B-3 E2E & attack suite for `RecursiveOodAir`:
//! Proves and verifies exact `F_{p^5}` quotient chunk recomposition and OOD
//! constraint Horner folding (`F(zeta) == Z_H(zeta) * Q(zeta)`) across real
//! multi-user `P3I3` inner STARK proofs inside ONE outer SHA-256-FRI STARK proof.

use std::time::Instant;

use mastercoin_ledger_core::{AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P};
use mastercoin_stark::config::{batch_verifier_config, Challenge, Val};
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::recursive_ood_air::{
    ood_air_trace_height, RecursiveOodAir, OOD_AIR_WIDTH, OOD_NUM_PERIODIC, OOD_PUBLIC_INPUTS_LEN,
};
use mastercoin_stark::{
    extract_inner_ood_claim, keypair_from_seed, prove_inner_private_transfer,
    prove_recursive_ood_batch, verify_recursive_ood_batch, InputNoteWitness, OutputNoteWitness,
    StarkDigest, TransferWitness,
};
use p3_air::symbolic::AirLayout;
use p3_commit::Pcs;
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::{get_log_num_quotient_chunks_for_domain, StarkGenericConfig};

fn digest_seed(tag: u32) -> StarkDigest {
    StarkDigest([
        tag.wrapping_mul(17).wrapping_add(1) % BABY_BEAR_P,
        tag.wrapping_mul(31).wrapping_add(2) % BABY_BEAR_P,
        tag.wrapping_mul(47).wrapping_add(3) % BABY_BEAR_P,
        tag.wrapping_mul(61).wrapping_add(4) % BABY_BEAR_P,
        tag.wrapping_mul(73).wrapping_add(5) % BABY_BEAR_P,
        tag.wrapping_mul(89).wrapping_add(6) % BABY_BEAR_P,
        tag.wrapping_mul(101).wrapping_add(7) % BABY_BEAR_P,
        tag.wrapping_mul(113).wrapping_add(8) % BABY_BEAR_P,
    ])
}

fn sample_shield_proof(
    net: LedgerNetwork,
    seed: u8,
    amount: u64,
) -> (mastercoin_ledger_core::PrivateTransferStatement, Vec<u8>) {
    let root = empty_root(net).to_bytes();
    let (_sk, pk) = keypair_from_seed(net, &[seed; 32]);
    let mut acct: AccountId = [0x02u8; 33];
    acct[1] = seed;
    let wit = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(
                digest_seed(seed as u32 * 10 + 1),
                digest_seed(seed as u32 * 10 + 2),
            ),
            InputNoteWitness::dummy(
                digest_seed(seed as u32 * 10 + 3),
                digest_seed(seed as u32 * 10 + 4),
            ),
        ],
        outputs: [
            OutputNoteWitness {
                amount,
                pk_hash: pk,
                salt: digest_seed(seed as u32 * 10 + 5),
            },
            OutputNoteWitness {
                amount: 0,
                pk_hash: pk,
                salt: digest_seed(seed as u32 * 10 + 6),
            },
        ],
    };
    prove_inner_private_transfer(
        net,
        1,
        PrivateDeltaMode::Shield,
        amount,
        Some(acct),
        root,
        &wit,
    )
    .unwrap()
}

#[test]
fn recursive_ood_air_proves_real_multi_user_p3i3_ood_constraints_and_rejects_tamper() {
    let net = LedgerNetwork::Signet;
    let (stmt1, proof1) = sample_shield_proof(net, 0x31, 40_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x32, 60_000);

    let c1 = extract_inner_ood_claim(net, &stmt1, &proof1)
        .expect("extracting OOD claim from real P3I3 proof 1 must succeed");
    let c2 = extract_inner_ood_claim(net, &stmt2, &proof2)
        .expect("extracting OOD claim from real P3I3 proof 2 must succeed");
    assert_eq!(c1.quotient_chunks.len(), 8);
    assert_eq!(c2.quotient_chunks.len(), 8);
    assert!(
        c1.constraints.len() > 200,
        "BatchTransferAir should expose >200 OOD constraint residuals, got {}",
        c1.constraints.len()
    );

    let claims = [c1, c2];
    let air = RecursiveOodAir::new(&claims).unwrap();
    let cfg = batch_verifier_config();
    let height = ood_air_trace_height(&claims).unwrap();
    let init_domain = <mastercoin_stark::config::Pcs as Pcs<
        Challenge,
        mastercoin_stark::config::Challenger,
    >>::natural_domain_for_degree(cfg.pcs(), height);
    let layout = AirLayout {
        main_width: OOD_AIR_WIDTH,
        num_public_values: OOD_PUBLIC_INPUTS_LEN,
        num_periodic_columns: OOD_NUM_PERIODIC,
        ..Default::default()
    };
    let log_q = get_log_num_quotient_chunks_for_domain::<Val, _>(&air, layout, init_domain, 1);
    assert!(log_q <= 2, "RecursiveOodAir must stay <= 8 chunks, got log_q={log_q}");

    let t_prove = Instant::now();
    let ood_proof = prove_recursive_ood_batch(net, &claims)
        .expect("proving real multi-user RecursiveOodAir batch must succeed");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    verify_recursive_ood_batch(net, &claims, &ood_proof)
        .expect("verifying real multi-user RecursiveOodAir batch must succeed");
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[Phase 2B-3 RecursiveOodAir] K=2 real P3I3 proofs ({} OOD constraints + 16 quotient chunks): proof={} B, prove={:.1} ms, verify={:.2} ms",
        claims[0].constraints.len() + claims[1].constraints.len(),
        ood_proof.len(),
        prove_ms,
        ver_ms
    );

    // 1. Tampered constraint residual fails.
    let mut bad_c = claims.clone();
    bad_c[0].constraints[0] += Challenge::ONE;
    assert_eq!(
        verify_recursive_ood_batch(net, &bad_c, &ood_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 2. Tampered quotient chunk fails.
    let mut bad_q = claims.clone();
    bad_q[1].quotient_chunks[3] += Challenge::ONE;
    assert_eq!(
        verify_recursive_ood_batch(net, &bad_q, &ood_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 3. Tampered Z_H(zeta) fails.
    let mut bad_zh = claims.clone();
    bad_zh[0].z_h += Challenge::ONE;
    assert_eq!(
        verify_recursive_ood_batch(net, &bad_zh, &ood_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 4. Cross-network & Mainnet fail closed.
    assert_eq!(
        verify_recursive_ood_batch(LedgerNetwork::Regtest, &claims, &ood_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_recursive_ood_batch(LedgerNetwork::Mainnet, &claims, &ood_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}
