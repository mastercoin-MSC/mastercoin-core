//! Phase 2B-5 E2E and adversarial security suite for the hardened
//! unified recursive aggregator (`unified_recursive_air.rs`, `P3U3` v2):
//!
//! 1. Honest 2-user single outer proof (`< 397,235 B` Bitcoin Taproot cap,
//!    width 156, `log_q <= 2` / 8 hiding quotient chunks).
//! 2. Tampering, sub-proof transplant, inner-proof PoW/OOD corruption,
//!    statement substitution, duplicates, cross-network replay, Mainnet
//!    gate, and codec fuzzing attacks.
//! 3. Explicit B1 pre-verification OOM-bomb regression tests (`num_queries =
//!    65535, num_mats = 0 / sib_per_q = 0` rejected instantly with zero huge
//!    allocation).
//! 4. Explicit IB2 & IB3 adversarial forgery tests: unbacked `Unshield` mint
//!    statement forgery, Block 4 direct-prover forgeries (`F_BETA = 0`,
//!    arity-2 `F_ONEHOT[2] = 1` escape, fabricated quotient chunk/coeff),
//!    and Block 2 positional `U_M_IS_RIGHT` / `leaf_index` decoupling.

use std::time::Instant;

use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
};
use mastercoin_stark::config::{batch_prover_config, batch_verifier_config, Challenge, Val};
use mastercoin_stark::ext5_air::challenge_to_basis;
use mastercoin_stark::inner_codec::{decode_inner_proof, encode_inner_proof};
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::recursive_fri_air::{
    F_BETA, F_BETA2, F_BETA4, F_CUR, F_INV_L1, F_L1, F_LEAF, F_MID_L1, F_ONEHOT, F_XS, F_YNEXT,
};
use mastercoin_stark::unified_recursive_air::U_M_IS_RIGHT;
use mastercoin_stark::{
    build_unified_public_inputs, build_unified_trace, compute_unified_binding_digest,
    decode_unified_outer_proof, decode_unified_recursive_proof,
    encode_unified_recursive_proof, extract_inner_ood_claim, extract_real_inner_fri_fold_chains,
    extract_real_inner_merkle_openings, keypair_from_seed, parse_unified_outer_degree_bits,
    prove_inner_private_transfer, prove_unified_recursive_batch,
    record_inner_proof_sponge_transcript, unified_log_num_quotient_chunks,
    unified_num_quotient_chunks, unified_trace_height, verify_unified_recursive_batch,
    with_unified_outer_degree_bits, InputNoteWitness, OutputNoteWitness,
    RecursiveAggregateInnerClaim, StarkDigest, TransferWitness, UnifiedRecursiveAir,
    UnifiedRecursiveProof, BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES, MAX_UNIFIED_BATCH,
    MAX_UNIFIED_PROOF_BYTES, UNIFIED_AIR_WIDTH, UNIFIED_PROOF_MAGIC,
};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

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
) -> (PrivateTransferStatement, Vec<u8>) {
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

fn extract_real_claim(
    net: LedgerNetwork,
    stmt: &PrivateTransferStatement,
    inner_bytes: &[u8],
) -> RecursiveAggregateInnerClaim {
    let sponge = record_inner_proof_sponge_transcript(net, stmt, inner_bytes).unwrap();
    let ood = extract_inner_ood_claim(net, stmt, inner_bytes).unwrap();
    let fri = extract_real_inner_fri_fold_chains(net, stmt, inner_bytes).unwrap();
    let merkle_openings = extract_real_inner_merkle_openings(inner_bytes, &fri.query_indices).unwrap();
    RecursiveAggregateInnerClaim {
        sponge,
        ood,
        fri,
        merkle_openings,
    }
}

#[test]
fn unified_recursive_honest_two_user_single_proof_prove_and_verify() {
    let net = LedgerNetwork::Signet;
    let (stmt1, proof1) = sample_shield_proof(net, 0x41, 50_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x42, 75_000);
    assert_ne!(stmt1.nullifiers, stmt2.nullifiers);
    assert_ne!(stmt1.new_commitments, stmt2.new_commitments);

    let entries = vec![(stmt1.clone(), proof1.clone()), (stmt2.clone(), proof2.clone())];
    let t_prove = Instant::now();
    let p3u3_bytes = prove_unified_recursive_batch(net, &entries)
        .expect("aggregating two real P3I3 proofs into one unified P3U3 v2 proof must succeed");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(&p3u3_bytes[..4], &UNIFIED_PROOF_MAGIC);
    assert!(p3u3_bytes.len() <= MAX_UNIFIED_PROOF_BYTES);
    assert!(
        p3u3_bytes.len() < BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
        "hardened P3U3 v2 {} B must fit under Bitcoin Taproot standardness cap {} B",
        p3u3_bytes.len(),
        BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES
    );

    let decoded = decode_unified_recursive_proof(&p3u3_bytes).unwrap();
    assert_eq!(decoded.network, net);
    assert_eq!(decoded.inner_proofs.len(), 2);
    assert_eq!(encode_unified_recursive_proof(&decoded).unwrap(), p3u3_bytes);

    let derived = vec![
        extract_real_claim(net, &stmt1, &proof1),
        extract_real_claim(net, &stmt2, &proof2),
    ];
    let outer_bytes = decoded.outer_proof.len();
    let height = unified_trace_height(&derived).unwrap();
    let air = UnifiedRecursiveAir::new(&derived).unwrap();
    let log_q = unified_log_num_quotient_chunks(&air, height).unwrap();
    assert_eq!(UNIFIED_AIR_WIDTH, 156);
    assert!(log_q <= 2, "log_q must be pinned <= 2, got {log_q}");
    assert_eq!(unified_num_quotient_chunks(log_q), 8);

    let statements = vec![stmt1.clone(), stmt2.clone()];
    let t_ver = Instant::now();
    verify_unified_recursive_batch(net, &statements, &p3u3_bytes)
        .expect("verifying hardened P3U3 v2 against statements only must succeed");
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[Phase 2B-5 Hardened UnifiedRecursive] N=2 real P3I3 users: width={}, height={}, log_q={}, outer_stark_proof={} B, total_P3U3={} B, cap={} B, prove={:.1} ms, verify={:.2} ms",
        UNIFIED_AIR_WIDTH,
        height,
        log_q,
        outer_bytes,
        p3u3_bytes.len(),
        BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
        prove_ms,
        ver_ms,
    );
}

#[test]
fn unified_recursive_rejects_tampering_transplant_and_codec_attacks() {
    let net = LedgerNetwork::Signet;
    let (stmt_a1, proof_a1) = sample_shield_proof(net, 0x51, 40_000);
    let (stmt_a2, proof_a2) = sample_shield_proof(net, 0x52, 60_000);
    let (stmt_b1, proof_b1) = sample_shield_proof(net, 0x53, 90_000);

    let agg_a = prove_unified_recursive_batch(
        net,
        &[(stmt_a1.clone(), proof_a1.clone()), (stmt_a2.clone(), proof_a2)],
    )
    .unwrap();
    let agg_b = prove_unified_recursive_batch(net, &[(stmt_b1.clone(), proof_b1)]).unwrap();
    let stmts_a = vec![stmt_a1.clone(), stmt_a2.clone()];
    verify_unified_recursive_batch(net, &stmts_a, &agg_a).unwrap();
    verify_unified_recursive_batch(net, &[stmt_b1.clone()], &agg_b).unwrap();

    let proof_a = decode_unified_recursive_proof(&agg_a).unwrap();
    let proof_b = decode_unified_recursive_proof(&agg_b).unwrap();

    // Transplanted single outer proof from batch B.
    let mut t_outer = proof_a.clone();
    t_outer.outer_proof = proof_b.outer_proof.clone();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_outer).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Transplanted inner proof from batch B.
    let mut t_inner = proof_a.clone();
    t_inner.inner_proofs[0] = proof_b.inner_proofs[0].clone();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_inner).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Corrupted inner PoW witness (`query_pow_witness`).
    let mut bad_pow_inner = decode_inner_proof(&proof_a1).unwrap();
    bad_pow_inner.opening_proof.1.query_pow_witness += Val::ONE;
    let mut t_pow = proof_a.clone();
    t_pow.inner_proofs[0] = encode_inner_proof(&bad_pow_inner).unwrap();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_pow).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Corrupted inner OOD quotient chunk.
    let mut bad_q_inner = decode_inner_proof(&proof_a1).unwrap();
    bad_q_inner.opened_values.quotient_chunks[0][0] += Val::ONE;
    let mut t_q = proof_a.clone();
    t_q.inner_proofs[0] = encode_inner_proof(&bad_q_inner).unwrap();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_q).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Tampered binding digest.
    let mut t_dig = proof_a.clone();
    t_dig.binding_digest[0] ^= 0x01;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_dig).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Tampered outer proof bytes & wrong degree_bits.
    let mut t_bytes = proof_a.clone();
    let mid = t_bytes.outer_proof.len() / 2;
    t_bytes.outer_proof[mid] ^= 0xFF;
    assert!(verify_unified_recursive_batch(
        net,
        &stmts_a,
        &encode_unified_recursive_proof(&t_bytes).unwrap()
    )
    .is_err());

    let mut t_degree = proof_a.clone();
    let deg = parse_unified_outer_degree_bits(&proof_a.outer_proof).unwrap();
    t_degree.outer_proof = with_unified_outer_degree_bits(&proof_a.outer_proof, deg + 1).unwrap();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_degree).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Statement swap / substitution / duplicates / Mainnet / cross-network.
    assert_eq!(
        verify_unified_recursive_batch(net, &[stmt_a2.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_stmt = stmt_a1.clone();
    bad_stmt.delta_amount += 1;
    assert_eq!(
        verify_unified_recursive_batch(net, &[bad_stmt, stmt_a2.clone()], &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_unified_recursive_batch(net, &[stmt_a1.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );
    let mut dup_cm = stmt_a2.clone();
    dup_cm.new_commitments[0] = stmt_a1.new_commitments[0];
    assert_eq!(
        verify_unified_recursive_batch(net, &[stmt_a1.clone(), dup_cm], &agg_a).unwrap_err(),
        LedgerError::DuplicateNoteCommitment
    );
    assert_eq!(
        prove_unified_recursive_batch(net, &[]).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
    let (stmt_dup, proof_dup) = sample_shield_proof(net, 0x54, 10_000);
    let oversize: Vec<_> = (0..MAX_UNIFIED_BATCH + 1)
        .map(|_| (stmt_dup.clone(), proof_dup.clone()))
        .collect();
    assert_eq!(
        prove_unified_recursive_batch(net, &oversize).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
    assert_eq!(
        verify_unified_recursive_batch(LedgerNetwork::Regtest, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_unified_recursive_batch(LedgerNetwork::Mainnet, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Codec fuzzing + old v1 version rejection.
    assert!(verify_unified_recursive_batch(net, &stmts_a, &agg_a[..agg_a.len() - 1]).is_err());
    assert!(decode_unified_recursive_proof(&agg_a[..8]).is_err());
    let mut trailing = agg_a.clone();
    trailing.push(0);
    assert_eq!(
        verify_unified_recursive_batch(net, &stmts_a, &trailing).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_magic = agg_a.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        verify_unified_recursive_batch(net, &stmts_a, &bad_magic).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_ver = agg_a.clone();
    bad_ver[4] = 1; // v1 rejected
    assert_eq!(
        decode_unified_recursive_proof(&bad_ver).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &vec![0u8; MAX_UNIFIED_PROOF_BYTES + 1]
        )
        .unwrap_err(),
        LedgerError::ProofTooLarge
    );
}

#[test]
fn unified_outer_codec_rejects_oom_amplification_bombs_instantly() {
    // Build a minimal valid compact outer prefix up to `input_openings` (~6.5 KB total),
    // then inject zero-width amplification bombs (`num_queries = 65535, num_mats = 0`,
    // `sib_per_q = 0`, and `read_hiding` with `num_queries = 65535, num_mats = 0`).
    let mut prefix = Vec::with_capacity(8192);
    prefix.push(12); // degree_bits
    prefix.extend_from_slice(&0u32.to_le_bytes()); // ood_pow_witness
    prefix.extend_from_slice(&[0u8; 32 * 3]); // trace, quotient, random caps
    prefix.extend_from_slice(&vec![0u8; UNIFIED_AIR_WIDTH * 2 * 20]); // trace_local + trace_next
    prefix.push(1); // num_chunks = 1
    prefix.push(1); // chunk_cols = 1
    prefix.extend_from_slice(&[0u8; 20]); // 1 quotient challenge
    prefix.extend_from_slice(&[0u8; 5 * 20]); // NUM_RANDOM_CODEWORDS = 5
    // rand_openings: 1 round, 1 mat, 1 pt, 1 val
    prefix.extend_from_slice(&[1, 1, 1, 1]);
    prefix.extend_from_slice(&[0u8; 20]);
    prefix.extend_from_slice(&0u32.to_le_bytes()); // batch_pow_witness
    prefix.push(1); // num_commits = 1
    prefix.extend_from_slice(&[0u8; 32]);
    prefix.push(0); // num_pows = 0

    // Bomb 1: input_openings with num_input_batches = 255, num_queries = 65535, num_mats = 0!
    let mut bomb1 = prefix.clone();
    bomb1.push(255);
    for _ in 0..255 {
        bomb1.extend_from_slice(&u16::MAX.to_le_bytes()); // num_queries = 65535
        bomb1.push(0); // num_mats = 0
    }
    let t0 = Instant::now();
    assert_eq!(
        decode_unified_outer_proof(&bomb1).err(),
        Some(LedgerError::InvalidStarkProof)
    );
    assert!(
        t0.elapsed().as_millis() < 50,
        "OOM bomb 1 must fail instantaneously"
    );

    // Bomb 2: valid 1-batch input_opening header, then read_hiding() with num_queries = 65535, num_mats = 0!
    let mut bomb2 = prefix.clone();
    bomb2.push(1); // num_input_batches = 1
    bomb2.extend_from_slice(&1u16.to_le_bytes()); // num_queries = 1
    bomb2.push(1); // num_mats = 1
    bomb2.extend_from_slice(&1u16.to_le_bytes()); // mat_width = 1
    bomb2.extend_from_slice(&0u32.to_le_bytes()); // 1 opened Val
    // read_hiding() bomb:
    bomb2.extend_from_slice(&u16::MAX.to_le_bytes()); // num_queries = 65535
    bomb2.push(0); // num_mats = 0
    let t1 = Instant::now();
    assert_eq!(
        decode_unified_outer_proof(&bomb2).err(),
        Some(LedgerError::InvalidStarkProof)
    );
    assert!(
        t1.elapsed().as_millis() < 50,
        "OOM bomb 2 must fail instantaneously"
    );

    // Bomb 3: valid 1-batch input_opening + hiding, then commit_phase_openings with
    // num_commit_steps = 255, num_queries = 65535, sib_per_q = 0!
    let mut bomb3 = prefix;
    bomb3.push(1); // num_input_batches = 1
    bomb3.extend_from_slice(&1u16.to_le_bytes()); // num_queries = 1
    bomb3.push(1); // num_mats = 1
    bomb3.extend_from_slice(&1u16.to_le_bytes()); // mat_width = 1
    bomb3.extend_from_slice(&0u32.to_le_bytes()); // 1 opened Val
    // valid minimal hiding proof (1 query, 1 mat, 4 salts, 0 siblings):
    bomb3.extend_from_slice(&1u16.to_le_bytes());
    bomb3.push(1);
    bomb3.extend_from_slice(&[0u8; 16]);
    bomb3.extend_from_slice(&0u16.to_le_bytes());
    // commit_phase_openings bomb:
    bomb3.push(255);
    for _ in 0..255 {
        bomb3.extend_from_slice(&u16::MAX.to_le_bytes()); // num_queries = 65535
        bomb3.push(0); // sib_per_q = 0
    }
    let t2 = Instant::now();
    assert_eq!(
        decode_unified_outer_proof(&bomb3).err(),
        Some(LedgerError::InvalidStarkProof)
    );
    assert!(
        t2.elapsed().as_millis() < 50,
        "OOM bomb 3 must fail instantaneously"
    );
}

fn put_ext(values: &mut [Val], row: usize, col: usize, x: &Challenge) {
    let coeffs = challenge_to_basis(x);
    for j in 0..5 {
        values[row * UNIFIED_AIR_WIDTH + col + j] = coeffs[j];
    }
}

#[test]
fn unified_recursive_air_blocks_statement_and_block4_block2_forgeries() {
    let net = LedgerNetwork::Signet;
    let (honest_stmt, honest_inner) = sample_shield_proof(net, 0x67, 50_000);
    let real_claim = extract_real_claim(net, &honest_stmt, &honest_inner);
    let inners = vec![real_claim.clone()];
    let honest_trace = build_unified_trace(&inners).unwrap();

    // Compute exact block start row offsets for single-inner trace:
    let sponge_rows = real_claim.sponge.steps.len() * 5;
    let merkle_steps: usize = real_claim.merkle_openings.iter().map(|o| o.steps.len()).sum();
    let merkle_rows = merkle_steps * 5;
    let ood_rows = real_claim.ood.quotient_chunks.len() + real_claim.ood.constraints.len() + 1;
    let block2_start = sponge_rows;
    let block4_quot_start = sponge_rows + merkle_rows + ood_rows;
    let block4_fold_start = block4_quot_start + real_claim.fri.quotient_opening.steps.len();

    let prover_cfg = batch_prover_config();
    let verifier_cfg = batch_verifier_config();

    // IB2: Unbacked 1,000,000,000 MSC Unshield mint statement paired with honest outer/inner proof fails.
    let fake_unshield = PrivateTransferStatement {
        asset: 1,
        mode: PrivateDeltaMode::Unshield,
        delta_amount: 1_000_000_000,
        bound_account: Some([0x02u8; 33]),
        merkle_root: empty_root(net).to_bytes(),
        nullifiers: [digest_seed(801).to_bytes(), digest_seed(802).to_bytes()],
        new_commitments: [digest_seed(803).to_bytes(), digest_seed(804).to_bytes()],
    };
    let honest_p3u3 =
        prove_unified_recursive_batch(net, &[(honest_stmt.clone(), honest_inner.clone())]).unwrap();
    let decoded = decode_unified_recursive_proof(&honest_p3u3).unwrap();
    let forged_dig =
        compute_unified_binding_digest(net, &[fake_unshield.clone()], &inners).unwrap();
    let forged_p3u3 = encode_unified_recursive_proof(&UnifiedRecursiveProof {
        network: net,
        binding_digest: forged_dig,
        inner_proofs: vec![honest_inner.clone()],
        outer_proof: decoded.outer_proof.clone(),
    })
    .unwrap();
    assert_eq!(
        verify_unified_recursive_batch(net, &[fake_unshield], &forged_p3u3).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "IB2: unbacked Unshield mint P3U3 MUST be rejected"
    );

    // IB3-A: Direct-prover Block 4 quotient forgery (`F_LEAF[0] = forged_recomposed, F_BETA = 1`).
    {
        let mut forged_inners = inners.clone();
        forged_inners[0].fri.quotient_opening.recomposed += Challenge::ONE;
        let target = forged_inners[0].fri.quotient_opening.recomposed;
        let mut vals = honest_trace.values.clone();
        put_ext(&mut vals, block4_quot_start, F_LEAF, &target);
        put_ext(&mut vals, block4_quot_start, F_BETA, &Challenge::ONE);
        put_ext(&mut vals, block4_quot_start, F_CUR, &Challenge::ZERO);
        put_ext(&mut vals, block4_quot_start, F_MID_L1, &target);
        put_ext(&mut vals, block4_quot_start, F_YNEXT, &target);
        for k in 1..forged_inners[0].fri.quotient_opening.steps.len() {
            let row = block4_quot_start + k;
            put_ext(&mut vals, row, F_LEAF, &Challenge::ZERO);
            put_ext(&mut vals, row, F_BETA, &Challenge::ZERO);
            put_ext(&mut vals, row, F_CUR, &target);
            put_ext(&mut vals, row, F_MID_L1, &Challenge::ZERO);
            put_ext(&mut vals, row, F_YNEXT, &target);
        }
        let air = UnifiedRecursiveAir::new(&forged_inners).unwrap();
        let pi: Vec<Val> = build_unified_public_inputs(net, &forged_inners)
            .unwrap()
            .into_iter()
            .map(Val::new)
            .collect();
        let forged_proof = p3_uni_stark::prove(
            &prover_cfg,
            &air,
            RowMajorMatrix::new(vals, UNIFIED_AIR_WIDTH),
            &pi,
        )
        .unwrap();
        assert!(
            p3_uni_stark::verify(&verifier_cfg, &air, &forged_proof, &pi).is_err(),
            "IB3-A: Block 4 fabricated quotient chunk/coeff MUST be rejected in-circuit"
        );
    }

    // IB3-B: Direct-prover Block 4 arity-2 `F_ONEHOT[2] = 1` escape & `F_BETA = 0` forgery on
    // round 3 (the final arity-2 fold round of chain 0).
    {
        let mut forged_inners = inners.clone();
        forged_inners[0].fri.fold_openings[0].final_value += Challenge::ONE;
        let target = forged_inners[0].fri.fold_openings[0].final_value;
        let row = block4_fold_start + 3; // round index 3 has log_arity == 1 (arity 2)
        let r3 = &real_claim.fri.fold_openings[0].rounds[3];
        assert_eq!(r3.evals.len(), 2);
        let cur_r3 = real_claim.fri.fold_openings[0].rounds[2].folded;
        let x_lo = r3.points[0];
        let inv = (x_lo + x_lo).inverse();

        let mut vals = honest_trace.values.clone();
        for k in 0..8 {
            vals[row * UNIFIED_AIR_WIDTH + F_ONEHOT + k] = if k == 2 { Val::ONE } else { Val::ZERO };
        }
        put_ext(&mut vals, row, F_CUR, &cur_r3);
        put_ext(&mut vals, row, F_LEAF + 2 * 5, &cur_r3);
        put_ext(&mut vals, row, F_LEAF, &target);
        put_ext(&mut vals, row, F_LEAF + 5, &target);
        put_ext(&mut vals, row, F_BETA, &Challenge::ZERO);
        put_ext(&mut vals, row, F_BETA2, &Challenge::ZERO);
        put_ext(&mut vals, row, F_BETA4, &Challenge::ZERO);
        vals[row * UNIFIED_AIR_WIDTH + F_XS] = x_lo;
        vals[row * UNIFIED_AIR_WIDTH + F_XS + 1] = -x_lo;
        vals[row * UNIFIED_AIR_WIDTH + F_INV_L1] = inv;
        put_ext(&mut vals, row, F_MID_L1, &Challenge::ZERO);
        put_ext(&mut vals, row, F_L1, &target);
        put_ext(&mut vals, row, F_YNEXT, &target);

        let air = UnifiedRecursiveAir::new(&forged_inners).unwrap();
        let pi: Vec<Val> = build_unified_public_inputs(net, &forged_inners)
            .unwrap()
            .into_iter()
            .map(Val::new)
            .collect();
        let forged_proof = p3_uni_stark::prove(
            &prover_cfg,
            &air,
            RowMajorMatrix::new(vals, UNIFIED_AIR_WIDTH),
            &pi,
        )
        .unwrap();
        assert!(
            p3_uni_stark::verify(&verifier_cfg, &air, &forged_proof, &pi).is_err(),
            "IB3-B: Block 4 F_BETA=0 + arity-2 F_ONEHOT[2]=1 escape MUST be rejected in-circuit"
        );
    }

    // Block 2 positional `U_M_IS_RIGHT` forgery: flipping bit 0 of `leaf_index` in the claim
    // while keeping the honest trace MUST be rejected in-circuit by `UP_MK_IS_RIGHT`!
    {
        let mut flipped_claim = inners.clone();
        flipped_claim[0].merkle_openings[0].steps[0].1 =
            !flipped_claim[0].merkle_openings[0].steps[0].1;
        let air = UnifiedRecursiveAir::new(&flipped_claim).unwrap();
        let pi: Vec<Val> = build_unified_public_inputs(net, &flipped_claim)
            .unwrap()
            .into_iter()
            .map(Val::new)
            .collect();
        // Even if the prover leaves `U_M_IS_RIGHT` at the honest value (which satisfies
        // the Poseidon2 Merkle hash!), `UP_MK_IS_RIGHT` mismatch rejects the proof.
        assert_ne!(
            honest_trace.values[block2_start * UNIFIED_AIR_WIDTH + U_M_IS_RIGHT],
            Val::new(u32::from(flipped_claim[0].merkle_openings[0].steps[0].1))
        );
        let forged_proof =
            p3_uni_stark::prove(&prover_cfg, &air, honest_trace.clone(), &pi).unwrap();
        assert!(
            p3_uni_stark::verify(&verifier_cfg, &air, &forged_proof, &pi).is_err(),
            "Block 2 positional U_M_IS_RIGHT mismatch MUST be rejected in-circuit"
        );
    }
}
