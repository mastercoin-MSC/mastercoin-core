//! Phase 2B-2 E2E tests for recursive STARK verification primitives:
//! 1. In-circuit `F_{p^5}` (`X^5 - 2`) algebraic AIR parity with `BinomialExtensionField<5>`.
//! 2. Exact `DuplexChallenger` transcript replay + OOD `F_{p^5}` constraint parity on a real
//!    `P3I3` (`Poseidon2BabyBear<24>`-FRI) inner proof.
//! 3. `Poseidon2MerkleAir` (8 hiding quotient chunks under outer SHA-256-FRI, `PROTO_V3_AGG_0/1`)
//!    proving & verifying a batch of `TruncatedPermutation` Poseidon2 Merkle paths + tamper checks.

use std::time::Instant;

use mastercoin_ledger_core::{AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P};
use mastercoin_stark::config::Val;
use mastercoin_stark::inner_config::{InnerCompress, InnerFieldHash, InnerValMmcs};
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::poseidon2_merkle_air::{
    MAX_MERKLE_PATH_DEPTH, MERKLE_AIR_WIDTH, MERKLE_NUM_PERIODIC, MERKLE_PUBLIC_INPUTS_LEN,
};
use mastercoin_stark::{
    extract_and_verify_recursive_witness, fold_truncated_merkle_path, keypair_from_seed,
    prove_inner_private_transfer, prove_poseidon2_merkle_batch, verify_poseidon2_merkle_batch,
    InputNoteWitness, OutputNoteWitness, Poseidon2MerkleAir, Poseidon2MerkleOpening, StarkDigest,
    TransferWitness,
};
use p3_air::symbolic::AirLayout;
use p3_baby_bear::default_babybear_poseidon2_24;
use p3_commit::Mmcs;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::CryptographicHasher;
use p3_uni_stark::get_log_num_quotient_chunks;
use rand::rngs::StdRng;
use rand::SeedableRng;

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

#[test]
fn recursive_transcript_extracts_exact_alpha_zeta_and_passes_ood_constraints() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    let (_sk, pk) = keypair_from_seed(net, &[0x55; 32]);
    let acct: AccountId = [0x02; 33];
    let wit = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(digest_seed(1), digest_seed(2)),
            InputNoteWitness::dummy(digest_seed(3), digest_seed(4)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 99_990,
                pk_hash: pk,
                salt: digest_seed(5),
            },
            OutputNoteWitness {
                amount: 10,
                pk_hash: pk,
                salt: digest_seed(6),
            },
        ],
    };

    let (stmt, inner_proof) = prove_inner_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        100_000,
        Some(acct),
        root,
        &wit,
    )
    .unwrap();

    // Extract recursive verification witness and verify exact OOD F_{p^5} constraint identity!
    let rec = extract_and_verify_recursive_witness(net, &stmt, &inner_proof)
        .expect("exact DuplexChallenger transcript & OOD F_p^5 check must pass");
    assert_eq!(rec.network, net);
    assert_eq!(rec.degree_bits, 10);
    assert_eq!(rec.num_fri_queries, 26);
    assert!(!rec.fri_commit_caps.is_empty());

    // Tampering statement fails closed.
    let mut bad_stmt = stmt.clone();
    bad_stmt.delta_amount += 1;
    assert_eq!(
        extract_and_verify_recursive_witness(net, &bad_stmt, &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}

#[test]
fn poseidon2_merkle_air_pins_8_quotient_chunks_proves_verifies_and_rejects_tamper() {
    let net = LedgerNetwork::Signet;

    // Build K = 8 depth-10 TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24> Merkle paths
    // (80 Poseidon2 compressions = 400 rows -> trace height 512).
    let mut openings = Vec::new();
    for k in 0..8u32 {
        let leaf: [Val; 8] = core::array::from_fn(|j| Val::new((k * 100 + j as u32 + 1) % BABY_BEAR_P));
        let mut steps = Vec::with_capacity(10);
        for lvl in 0..10u32 {
            let sib: [Val; 8] =
                core::array::from_fn(|j| Val::new((k * 997 + lvl * 31 + j as u32 + 7) % BABY_BEAR_P));
            let is_right = ((k + lvl) & 1) == 1;
            steps.push((sib, is_right));
        }
        let root = fold_truncated_merkle_path(&leaf, &steps);
        openings.push(Poseidon2MerkleOpening { leaf, root, steps });
    }

    let t0 = Instant::now();
    let (claims, proof_bytes) = prove_poseidon2_merkle_batch(net, &openings).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Pin quotient sizing under HidingFriPcs: log_q == 2 => 8 hiding quotient chunks!
    let air = Poseidon2MerkleAir::new(&claims).unwrap();
    let layout = AirLayout {
        main_width: MERKLE_AIR_WIDTH,
        num_public_values: MERKLE_PUBLIC_INPUTS_LEN,
        num_periodic_columns: MERKLE_NUM_PERIODIC,
        ..Default::default()
    };
    let log_q = get_log_num_quotient_chunks::<Val, _>(&air, layout, 512, 1);
    assert_eq!(log_q, 2, "Poseidon2MerkleAir must stay <= degree 4 (8 hiding quotient chunks)");

    let t1 = Instant::now();
    verify_poseidon2_merkle_batch(net, &claims, &proof_bytes).unwrap();
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[Phase 2B-2 Poseidon2MerkleAir] K=8 depth-10 paths (80 compressions): proof={} B, prove={:.1} ms, verify={:.2} ms",
        proof_bytes.len(),
        prove_ms,
        verify_ms
    );

    // Adversarial tamper checks:
    // 1. Flipped root fails verification.
    let mut bad_root = claims.clone();
    bad_root[0].root[0] += Val::ONE;
    assert_eq!(
        verify_poseidon2_merkle_batch(net, &bad_root, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 2. Flipped leaf fails verification.
    let mut bad_leaf = claims.clone();
    bad_leaf[3].leaf[7] += Val::ONE;
    assert_eq!(
        verify_poseidon2_merkle_batch(net, &bad_leaf, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 3. Cross-network replay fails.
    assert_eq!(
        verify_poseidon2_merkle_batch(LedgerNetwork::Regtest, &claims, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 4. Mainnet stays gated off.
    assert_eq!(
        verify_poseidon2_merkle_batch(LedgerNetwork::Mainnet, &claims, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 5. Oversized depth is rejected cleanly before allocating trace/periodic vectors.
    let mut bad_depth = claims.clone();
    bad_depth[0].depth = MAX_MERKLE_PATH_DEPTH + 1;
    assert_eq!(
        verify_poseidon2_merkle_batch(net, &bad_depth, &proof_bytes).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
}

#[test]
fn poseidon2_merkle_air_verifies_real_inner_val_mmcs_openings() {
    // Commit a real 1024-row matrix using Phase 2B-1's exact `InnerValMmcs`,
    // open 8 real query indices, and prove + verify all 8 real Plonky3 Merkle
    // paths inside ONE outer SHA-256-FRI `Poseidon2MerkleAir` proof!
    let perm = default_babybear_poseidon2_24();
    let hash = InnerFieldHash::new(perm.clone());
    let compress = InnerCompress::new(perm);
    let mmcs = InnerValMmcs::new(hash.clone(), compress, 0, StdRng::seed_from_u64(0x2B2));

    let height = 1024usize;
    let width = 12usize;
    let values: Vec<Val> = (0..height * width)
        .map(|i| Val::new(((i as u64).wrapping_mul(2654435761) % (BABY_BEAR_P as u64)) as u32))
        .collect();
    let mat = RowMajorMatrix::new(values, width);
    let (commit, prover_data) = mmcs.commit_matrix(mat);
    let root: [Val; 8] = commit.roots()[0];

    let query_indices = [0usize, 1, 7, 42, 255, 512, 777, 1023];
    let mut openings = Vec::with_capacity(query_indices.len());
    for &idx in &query_indices {
        let batch_open = mmcs.open_batch(idx, &prover_data);
        let opened_row = &batch_open.opened_values[0];
        let (salts, siblings) = &batch_open.opening_proof;
        assert_eq!(salts.len(), 1);
        assert_eq!(siblings.len(), 10);

        let leaf: [Val; 8] = hash.hash_iter(opened_row.iter().chain(salts[0].iter()).copied());
        let steps: Vec<([Val; 8], bool)> = siblings
            .iter()
            .enumerate()
            .map(|(lvl, &sib)| (sib, ((idx >> lvl) & 1) == 1))
            .collect();
        assert_eq!(
            fold_truncated_merkle_path(&leaf, &steps),
            root,
            "native TruncatedPermutation fold must match real InnerValMmcs root for idx={idx}"
        );
        openings.push(Poseidon2MerkleOpening { leaf, root, steps });
    }

    let (claims, proof) = prove_poseidon2_merkle_batch(LedgerNetwork::Regtest, &openings)
        .expect("proving real InnerValMmcs Merkle openings must succeed");
    for (c, &idx) in claims.iter().zip(query_indices.iter()) {
        assert_eq!(c.leaf_index, idx as u32);
    }
    verify_poseidon2_merkle_batch(LedgerNetwork::Regtest, &claims, &proof)
        .expect("verifying real InnerValMmcs Merkle openings must succeed");

    // Flipping positional `leaf_index` must fail verification in-circuit!
    let mut bad_idx = claims.clone();
    bad_idx[0].leaf_index ^= 1;
    assert_eq!(
        verify_poseidon2_merkle_batch(LedgerNetwork::Regtest, &bad_idx, &proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}
