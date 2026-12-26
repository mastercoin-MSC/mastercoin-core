//! Phase 2B-1 E2E, parallel multi-user verification benchmarks, and
//! adversarial attack suite for `Poseidon2BabyBear<24>`-FRI zero-trust
//! inner STARK proofs (`P3I3`, `MCPT` v3 foundation).

use std::time::Instant;

use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P,
};
use mastercoin_stark::inner_codec::{
    decode_inner_proof, parse_inner_proof_degree_bits, with_inner_proof_degree_bits,
};
use mastercoin_stark::params::{
    EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES,
};
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    keypair_from_seed, prove_inner_private_transfer, prove_private_batch, prove_private_transfer,
    verify_batch_stark_proof, verify_inner_batch_parallel, verify_inner_private_transfer,
    verify_stark_proof, BatchTransferInput, InputNoteWitness, OutputNoteWitness, StarkDigest,
    TransferWitness,
};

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

fn make_user_witness(network: LedgerNetwork, user_id: u32) -> (AccountId, u64, TransferWitness) {
    let mut seed = [0u8; 32];
    seed[0..4].copy_from_slice(&user_id.to_be_bytes());
    let (_sk, pk) = keypair_from_seed(network, &seed);
    let mut acct: AccountId = [0x02; 33];
    acct[1..5].copy_from_slice(&user_id.to_be_bytes());
    let amt = 50_000 + u64::from(user_id);
    let base = (user_id + 1) * 10;
    let witness = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(digest_seed(base), digest_seed(base + 1)),
            InputNoteWitness::dummy(digest_seed(base + 2), digest_seed(base + 3)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: amt - 10,
                pk_hash: pk,
                salt: digest_seed(base + 4),
            },
            OutputNoteWitness {
                amount: 10,
                pk_hash: pk,
                salt: digest_seed(base + 5),
            },
        ],
    };
    (acct, amt, witness)
}

#[test]
fn inner_v3_honest_prove_verify_compact_and_multi_user_parallel_batch() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();

    // 1. Single user proves locally with Poseidon2-FRI (secrets never leave device).
    let (acct0, amt0, wit0) = make_user_witness(net, 0);
    let t0 = Instant::now();
    let (stmt0, proof0) = prove_inner_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        amt0,
        Some(acct0),
        root,
        &wit0,
    )
    .unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    verify_inner_private_transfer(net, &stmt0, &proof0).unwrap();
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let decoded = decode_inner_proof(&proof0).unwrap();
    let bincode_len = bincode::serialize(&decoded).unwrap().len();
    assert!(proof0.len() < bincode_len);
    assert_eq!(
        parse_inner_proof_degree_bits(&proof0),
        Some(EXPECTED_INNER_PROOF_DEGREE_BITS)
    );
    eprintln!(
        "[Phase 2B-1 Poseidon2-FRI Inner] P3I3={} B (vs bincode={} B, saved {} B), prove={:.1} ms, verify={:.2} ms",
        proof0.len(),
        bincode_len,
        bincode_len - proof0.len(),
        prove_ms,
        verify_ms
    );

    // 2. Mandatory hiding PCS non-determinism.
    let (_s_dup, proof0_b) = prove_inner_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        amt0,
        Some(acct0),
        root,
        &wit0,
    )
    .unwrap();
    assert_ne!(proof0, proof0_b, "HidingFriPcs inner proofs must be randomized");

    // 3. Simulate N = 8 independent users each proving on their own device, then an
    //    untrusted batcher verifying all 8 proofs in parallel with zero witness access.
    let n_users = 8usize;
    let mut batch_items = Vec::with_capacity(n_users);
    batch_items.push((stmt0, proof0));
    for u in 1..n_users {
        let (acct, amt, wit) = make_user_witness(net, u as u32);
        let pair = prove_inner_private_transfer(
            net,
            31,
            PrivateDeltaMode::Shield,
            amt,
            Some(acct),
            root,
            &wit,
        )
        .unwrap();
        batch_items.push(pair);
    }

    let t_par = Instant::now();
    let report = verify_inner_batch_parallel(net, &batch_items).unwrap();
    let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(report.verified_count, n_users);
    assert_eq!(report.unique_roots, vec![root]);
    eprintln!(
        "[Phase 2B-1 Parallel Multi-User Verify] N={n_users} independent users verified in {:.2} ms ({:.2} ms/tx amortized)",
        par_ms,
        par_ms / (n_users as f64)
    );
}

#[test]
fn attack_inner_v3_domain_separation_mainnet_and_tamper_refused() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    let (acct, amt, wit) = make_user_witness(net, 42);

    // Mainnet refused on prover and verifier.
    let root_main = empty_root(LedgerNetwork::Mainnet).to_bytes();
    assert_eq!(
        prove_inner_private_transfer(
            LedgerNetwork::Mainnet,
            31,
            PrivateDeltaMode::Shield,
            amt,
            Some(acct),
            root_main,
            &wit
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    let (stmt, inner_proof) = prove_inner_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        amt,
        Some(acct),
        root,
        &wit,
    )
    .unwrap();

    // Cross-network replay refused.
    assert_eq!(
        verify_inner_private_transfer(LedgerNetwork::Mainnet, &stmt, &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_inner_private_transfer(LedgerNetwork::Regtest, &stmt, &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Cross-version domain separation: P3I3 inner proof must NOT verify under v1 or v2,
    // and v1 / v2 proofs must NOT verify under v3-inner!
    assert_eq!(
        verify_stark_proof(net, &stmt, &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &[stmt.clone()], &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let (_s1, v1_proof) = prove_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        amt,
        Some(acct),
        root,
        &wit,
    )
    .unwrap();
    assert_eq!(
        verify_inner_private_transfer(net, &stmt, &v1_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let (_s2, v2_proof) = prove_private_batch(
        net,
        &[root],
        &[BatchTransferInput {
            asset: 31,
            mode: PrivateDeltaMode::Shield,
            delta_amount: amt,
            bound_account: Some(acct),
            merkle_root: root,
            witness: wit.clone(),
        }],
    )
    .unwrap();
    assert_eq!(
        verify_inner_private_transfer(net, &stmt, &v2_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Degree-bits pin.
    for forged in [
        EXPECTED_INNER_PROOF_DEGREE_BITS - 1,
        EXPECTED_INNER_PROOF_DEGREE_BITS + 1,
        0,
    ] {
        let bad = with_inner_proof_degree_bits(&inner_proof, forged).unwrap();
        assert_eq!(
            verify_inner_private_transfer(net, &stmt, &bad).unwrap_err(),
            LedgerError::InvalidStarkProof
        );
    }

    // Tampered statement fields refused.
    let mut bad_nf = stmt.clone();
    bad_nf.nullifiers[0][31] ^= 1;
    assert_eq!(
        verify_inner_private_transfer(net, &bad_nf, &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    let mut bad_delta = stmt.clone();
    bad_delta.delta_amount += 1;
    assert_eq!(
        verify_inner_private_transfer(net, &bad_delta, &inner_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Codec attacks: oversize, truncation, trailing byte, non-canonical BabyBear limb, OOM bomb.
    let oversize = vec![0u8; MAX_INNER_STARK_PROOF_BYTES + 1];
    assert_eq!(
        verify_inner_private_transfer(net, &stmt, &oversize).unwrap_err(),
        LedgerError::ProofTooLarge
    );
    assert!(verify_inner_private_transfer(net, &stmt, &inner_proof[..inner_proof.len() - 1]).is_err());
    let mut trailing = inner_proof.clone();
    trailing.push(0);
    assert!(verify_inner_private_transfer(net, &stmt, &trailing).is_err());
    let mut non_canon = inner_proof.clone();
    non_canon[5..9].copy_from_slice(&BABY_BEAR_P.to_le_bytes());
    assert_eq!(
        decode_inner_proof(&non_canon).err(),
        Some(LedgerError::NonCanonicalFieldEncoding)
    );
    // Non-canonical Poseidon2 digest lane inside trace cap (bytes 9..13).
    let mut non_canon_cap = inner_proof.clone();
    non_canon_cap[9..13].copy_from_slice(&BABY_BEAR_P.to_le_bytes());
    assert_eq!(
        decode_inner_proof(&non_canon_cap).err(),
        Some(LedgerError::NonCanonicalFieldEncoding)
    );

    // Valid-header P3I3 zero-width OOM bombs must be rejected immediately without
    // allocating huge nested Vecs.
    let valid_prefix = || {
        let mut b = Vec::new();
        b.extend_from_slice(b"P3I3");
        b.push(EXPECTED_INNER_PROOF_DEGREE_BITS as u8);
        b.extend_from_slice(&0u32.to_le_bytes()); // ood_pow
        b.extend_from_slice(&[0u8; 32 * 3]); // 3 zero Poseidon2 caps (all lanes 0 < BABY_BEAR_P)
        let trace_evals_end = 4 + 1 + 4 + 96 + (mastercoin_stark::batch_air::WIDTH * 2 * 20);
        b.extend_from_slice(&inner_proof[4 + 1 + 4 + 96..trace_evals_end]);
        b.push(0); // num_chunks
        b.push(0); // chunk_cols
        b.extend_from_slice(&vec![0u8; mastercoin_stark::params::NUM_RANDOM_CODEWORDS * 20]);
        b.push(0); // num_rand_rounds
        b.extend_from_slice(&0u32.to_le_bytes()); // batch_pow_witness
        b.push(0); // num_commits
        b.push(0); // num_pows
        b
    };

    // Bomb 1: input_openings zero-width bomb (num_queries=65535, num_mats=255, mat_widths=[0; 255]).
    let mut bomb_input = valid_prefix();
    bomb_input.push(1);
    bomb_input.extend_from_slice(&u16::MAX.to_le_bytes());
    bomb_input.push(255);
    bomb_input.extend_from_slice(&[0u8; 255 * 2]);
    bomb_input.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_inner_proof(&bomb_input).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Bomb 2: input_openings zero mat_width with in-range num_queries=26.
    let mut bomb_input_zero_w = valid_prefix();
    bomb_input_zero_w.push(1);
    bomb_input_zero_w.extend_from_slice(&26u16.to_le_bytes());
    bomb_input_zero_w.push(1);
    bomb_input_zero_w.extend_from_slice(&0u16.to_le_bytes());
    bomb_input_zero_w.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_inner_proof(&bomb_input_zero_w).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Bomb 3: commit_phase_openings zero-sibling bomb (num_queries=65535, sib_per_q=0).
    let mut bomb_commit = valid_prefix();
    bomb_commit.push(0); // num_input_batches = 0
    bomb_commit.push(1); // num_commit_steps = 1
    bomb_commit.extend_from_slice(&u16::MAX.to_le_bytes());
    bomb_commit.push(0); // sib_per_q = 0
    bomb_commit.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_inner_proof(&bomb_commit).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Bomb 4: read_hiding_multiproof zero-mats bomb (num_queries=65535, num_mats=0).
    let mut bomb_hiding = valid_prefix();
    bomb_hiding.push(1); // num_input_batches = 1
    bomb_hiding.extend_from_slice(&0u16.to_le_bytes());
    bomb_hiding.push(0);
    bomb_hiding.extend_from_slice(&u16::MAX.to_le_bytes());
    bomb_hiding.push(0);
    bomb_hiding.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_inner_proof(&bomb_hiding).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Parallel batch verifier rejects duplicate nullifiers and any single poisoned proof.
    let dup_batch = vec![(stmt.clone(), inner_proof.clone()), (stmt.clone(), inner_proof.clone())];
    assert_eq!(
        verify_inner_batch_parallel(net, &dup_batch).unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );

    let (acct2, amt2, wit2) = make_user_witness(net, 99);
    let (stmt2, mut bad_proof2) = prove_inner_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        amt2,
        Some(acct2),
        root,
        &wit2,
    )
    .unwrap();
    let mid = bad_proof2.len() / 2;
    bad_proof2[mid] ^= 0x01;
    let poisoned_batch = vec![(stmt, inner_proof), (stmt2, bad_proof2)];
    assert_eq!(
        verify_inner_batch_parallel(net, &poisoned_batch).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}
