#![cfg(feature = "p3a4-verify")]

use mastercoin_ledger_core::{
    AccountId, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
};
use mastercoin_private_view::{
    build_statement_inclusion_proof, verify_p3a4_folded_batch_for_view,
    verify_p3a4_note_membership, verify_p3a4_note_membership_in_batch,
    verify_statement_inclusion_proof, PrivateNote, PrivateViewState, StatementMerkleProof,
};
use mastercoin_stark::fold_tree::MAX_P3A4_STATEMENTS_TREE_LEAVES;
use mastercoin_stark::poseidon2::{derive_secret_key, empty_root};
use mastercoin_stark::{
    build_p3a4_public_inputs, compute_statements_merkle_root, decode_p3a4_proof,
    encode_p3a4_proof, expected_p3a4_degree_bits, keypair_from_seed, prove_inner_private_transfer,
    prove_p3a4_folded_batch, statement_for_witness, InputNoteWitness, OutputNoteWitness,
    StarkDigest, TransferWitness, INNER_VERIFIER_WIDTH, MAX_P3A4_PROOF_BYTES,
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

fn root_to_words(network: LedgerNetwork, statements: &[PrivateTransferStatement]) -> [u32; 8] {
    let root = compute_statements_merkle_root(network, statements).expect("compute root");
    let pi = build_p3a4_public_inputs(network, statements.len() as u32, &root).expect("pi");
    let mut out = [0u32; 8];
    out.copy_from_slice(&pi[4..12]);
    out
}

fn synthetic_statement(
    network: LedgerNetwork,
    seed: u8,
    asset: u32,
    amount: u64,
) -> PrivateTransferStatement {
    let root = empty_root(network).to_bytes();
    let (_sk, pk) = keypair_from_seed(network, &[seed; 32]);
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
    statement_for_witness(
        network,
        asset,
        PrivateDeltaMode::Shield,
        amount,
        Some(acct),
        root,
        &wit,
    )
    .expect("synthetic statement")
}

fn prove_sample_inner(
    network: LedgerNetwork,
    seed: u8,
    asset: u32,
    amount: u64,
) -> (PrivateTransferStatement, Vec<u8>, StarkDigest) {
    let root = empty_root(network).to_bytes();
    let (_sk, pk) = keypair_from_seed(network, &[seed; 32]);
    let mut acct: AccountId = [0x02u8; 33];
    acct[1] = seed;
    let salt = digest_seed(seed as u32 * 10 + 5);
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
                salt,
            },
            OutputNoteWitness {
                amount: 0,
                pk_hash: pk,
                salt: digest_seed(seed as u32 * 10 + 6),
            },
        ],
    };
    let (stmt, proof_bytes) = prove_inner_private_transfer(
        network,
        asset,
        PrivateDeltaMode::Shield,
        amount,
        Some(acct),
        root,
        &wit,
    )
    .expect("prove inner P3I3");
    (stmt, proof_bytes, salt)
}

#[test]
fn statement_merkle_inclusion_all_leaves_and_negatives() {
    let net = LedgerNetwork::Signet;
    let pool: Vec<PrivateTransferStatement> = (0u8..16)
        .map(|i| synthetic_statement(net, 0x30 + i, 1 + (i as u32 % 3), 10_000 + i as u64 * 1_000))
        .collect();

    for n in [1usize, 2, 3, 4, 5, 16] {
        let batch = &pool[..n];
        let expected_root = root_to_words(net, batch);
        let expected_depth = n.next_power_of_two().trailing_zeros() as usize;

        for leaf_index in 0..n {
            let proof = build_statement_inclusion_proof(net, batch, leaf_index)
                .expect("build inclusion proof");
            assert_eq!(proof.leaf_index, leaf_index);
            assert_eq!(proof.batch_count, n);
            assert_eq!(proof.siblings.len(), expected_depth);
            if n == 1 {
                assert!(proof.siblings.is_empty());
            }

            verify_statement_inclusion_proof(net, &batch[leaf_index], &proof, &expected_root)
                .expect("verify inclusion proof");

            // Negative: wrong network.
            assert!(verify_statement_inclusion_proof(
                LedgerNetwork::Regtest,
                &batch[leaf_index],
                &proof,
                &expected_root,
            )
            .is_err());

            // Negative: tampered statement.
            let mut tampered_stmt = batch[leaf_index].clone();
            tampered_stmt.delta_amount += 1;
            assert!(verify_statement_inclusion_proof(
                net,
                &tampered_stmt,
                &proof,
                &expected_root,
            )
            .is_err());

            // Negative: tampered leaf_digest.
            let mut tampered_leaf = proof.clone();
            tampered_leaf.leaf_digest[0] = (tampered_leaf.leaf_digest[0] + 1) % BABY_BEAR_P;
            assert!(verify_statement_inclusion_proof(
                net,
                &batch[leaf_index],
                &tampered_leaf,
                &expected_root,
            )
            .is_err());

            // Negative: extra sibling.
            let mut extra_sib = proof.clone();
            extra_sib.siblings.push([0u32; 8]);
            assert!(verify_statement_inclusion_proof(
                net,
                &batch[leaf_index],
                &extra_sib,
                &expected_root,
            )
            .is_err());

            // Negative: missing sibling (when depth > 0).
            if !proof.siblings.is_empty() {
                let mut missing_sib = proof.clone();
                missing_sib.siblings.pop();
                assert!(verify_statement_inclusion_proof(
                    net,
                    &batch[leaf_index],
                    &missing_sib,
                    &expected_root,
                )
                .is_err());
            }
        }

        // Negative: swapped leaves and wrong leaf_index when n >= 2.
        if n >= 2 {
            let p0 = build_statement_inclusion_proof(net, batch, 0).unwrap();
            let p1 = build_statement_inclusion_proof(net, batch, 1).unwrap();
            assert!(verify_statement_inclusion_proof(net, &batch[1], &p0, &expected_root).is_err());
            assert!(verify_statement_inclusion_proof(net, &batch[0], &p1, &expected_root).is_err());
            let mut wrong_idx = p0.clone();
            wrong_idx.leaf_index = 1;
            assert!(
                verify_statement_inclusion_proof(net, &batch[0], &wrong_idx, &expected_root)
                    .is_err()
            );
            assert!(
                verify_statement_inclusion_proof(net, &batch[1], &wrong_idx, &expected_root)
                    .is_err()
            );
        }

        // Negative: unpaired trailing node must use empty_statement_node sentinel.
        if n == 3 || n == 5 {
            let mut bad_pad = build_statement_inclusion_proof(net, batch, n - 1).unwrap();
            bad_pad.siblings[0][0] = (bad_pad.siblings[0][0] + 1) % BABY_BEAR_P;
            assert!(verify_statement_inclusion_proof(
                net,
                &batch[n - 1],
                &bad_pad,
                &expected_root,
            )
            .is_err());
        }

        // Negative: wrong expected_root.
        let p0 = build_statement_inclusion_proof(net, batch, 0).unwrap();
        let mut bad_root = expected_root;
        bad_root[0] = (bad_root[0] + 1) % BABY_BEAR_P;
        assert!(verify_statement_inclusion_proof(net, &batch[0], &p0, &bad_root).is_err());

        // Negative: out-of-range leaf_index.
        assert!(build_statement_inclusion_proof(net, batch, n).is_err());
        let mut oob = p0.clone();
        oob.leaf_index = n;
        assert!(verify_statement_inclusion_proof(net, &batch[0], &oob, &expected_root).is_err());
    }

    // Negative: non-canonical BabyBear encodings rejected (>= BABY_BEAR_P).
    let batch2 = &pool[..2];
    let root2 = root_to_words(net, batch2);
    let p0 = build_statement_inclusion_proof(net, batch2, 0).unwrap();
    let mut non_canon_leaf = p0.clone();
    non_canon_leaf.leaf_digest[0] = BABY_BEAR_P;
    assert!(verify_statement_inclusion_proof(net, &batch2[0], &non_canon_leaf, &root2).is_err());
    let mut non_canon_sib = p0.clone();
    non_canon_sib.siblings[0][0] = BABY_BEAR_P + 1;
    assert!(verify_statement_inclusion_proof(net, &batch2[0], &non_canon_sib, &root2).is_err());
    let mut non_canon_root = root2;
    non_canon_root[7] = BABY_BEAR_P;
    assert!(verify_statement_inclusion_proof(net, &batch2[0], &p0, &non_canon_root).is_err());

    // Negative: batch_count == 0 and batch_count > MAX_P3A4_STATEMENTS_TREE_LEAVES (4096).
    assert!(build_statement_inclusion_proof(net, &[], 0).is_err());
    let zero_proof = StatementMerkleProof {
        leaf_index: 0,
        leaf_digest: p0.leaf_digest,
        siblings: Vec::new(),
        batch_count: 0,
    };
    assert!(verify_statement_inclusion_proof(net, &batch2[0], &zero_proof, &root2).is_err());

    let too_many: Vec<PrivateTransferStatement> =
        std::iter::repeat_with(|| pool[0].clone())
            .take(MAX_P3A4_STATEMENTS_TREE_LEAVES + 1)
            .collect();
    assert!(build_statement_inclusion_proof(net, &too_many, 0).is_err());
    let over_proof = StatementMerkleProof {
        leaf_index: 0,
        leaf_digest: p0.leaf_digest,
        siblings: vec![[0u32; 8]; 13],
        batch_count: MAX_P3A4_STATEMENTS_TREE_LEAVES + 1,
    };
    assert!(verify_statement_inclusion_proof(net, &batch2[0], &over_proof, &root2).is_err());
}

#[test]
fn p3a4_view_e2e_n2_batch_and_note_membership() {
    let net = LedgerNetwork::Signet;
    let seed0 = [0xA1u8; 32];
    let seed1 = [0xA2u8; 32];
    let (stmt0, inner0, salt0) = prove_sample_inner(net, 0xA1, 1, 15_000);
    let (stmt1, inner1, salt1) = prove_sample_inner(net, 0xA2, 2, 25_000);
    let stmts2 = vec![stmt0.clone(), stmt1.clone()];

    let t_prove = std::time::Instant::now();
    let proof_bytes = prove_p3a4_folded_batch(net, &[(stmt0.clone(), inner0), (stmt1.clone(), inner1)])
        .expect("prove P3A4 N=2");
    let prove_ms = t_prove.elapsed().as_millis();

    // Verify canonical decode -> encode round-trip matches byte-for-byte.
    let decoded = decode_p3a4_proof(&proof_bytes, INNER_VERIFIER_WIDTH).expect("decode P3A4");
    let reencoded = encode_p3a4_proof(&decoded, INNER_VERIFIER_WIDTH).expect("encode P3A4");
    assert_eq!(reencoded, proof_bytes);
    assert_eq!(decoded.batch_count, 2);
    assert_eq!(
        decoded.outer_proof.degree_bits,
        expected_p3a4_degree_bits(2).unwrap()
    );

    let t_verify = std::time::Instant::now();
    let summary = verify_p3a4_folded_batch_for_view(net, &stmts2, &proof_bytes)
        .expect("verify P3A4 N=2 for view");
    let verify_ms = t_verify.elapsed().as_millis();

    println!(
        "private-view P3A4 N=2 E2E: bytes={} ({:.1} KiB), prove_ms={prove_ms}, verify_ms={verify_ms}",
        proof_bytes.len(),
        proof_bytes.len() as f64 / 1024.0,
    );

    assert_eq!(summary.batch_count, 2);
    assert_eq!(summary.proof_bytes_len, proof_bytes.len());
    assert_eq!(summary.statements_merkle_root, root_to_words(net, &stmts2));
    assert_eq!(
        summary.nullifiers,
        vec![
            stmt0.nullifiers[0],
            stmt0.nullifiers[1],
            stmt1.nullifiers[0],
            stmt1.nullifiers[1],
        ]
    );
    assert_eq!(
        summary.output_commitments,
        vec![
            stmt0.new_commitments[0],
            stmt0.new_commitments[1],
            stmt1.new_commitments[0],
            stmt1.new_commitments[1],
        ]
    );

    // Note membership verification for both wallets (both pre-verified-root and full batch paths).
    let view0 = PrivateViewState::from_seed(net, seed0).unwrap();
    let view1 = PrivateViewState::from_seed(net, seed1).unwrap();
    let note0 = PrivateNote {
        asset: 1,
        amount: 15_000,
        salt: salt0,
        leaf: 0,
        spent: false,
        confirmed: false,
    };
    let note1 = PrivateNote {
        asset: 2,
        amount: 25_000,
        salt: salt1,
        leaf: 0,
        spent: false,
        confirmed: false,
    };

    let inc0 = build_statement_inclusion_proof(net, &stmts2, 0).unwrap();
    let mem0 = verify_p3a4_note_membership(
        &view0,
        &note0,
        &stmt0,
        &inc0,
        &summary.statements_merkle_root,
    )
    .expect("note0 membership");
    assert_eq!(mem0.output_slot, 0);
    assert_eq!(mem0.leaf_index, 0);
    assert_eq!(mem0.batch_count, 2);
    assert_eq!(mem0.commitment, stmt0.new_commitments[0]);
    assert_eq!(mem0.statements_merkle_root, summary.statements_merkle_root);

    let (summary1, mem1) =
        verify_p3a4_note_membership_in_batch(&view1, &note1, &stmts2, 1, &proof_bytes)
            .expect("note1 membership in batch");
    assert_eq!(summary1, summary);
    assert_eq!(mem1.output_slot, 0);
    assert_eq!(mem1.leaf_index, 1);
    assert_eq!(mem1.commitment, stmt1.new_commitments[0]);

    // Negative batch checks:
    // 1. Tampered statement.
    let mut tampered = stmts2.clone();
    tampered[1].delta_amount += 1;
    assert!(verify_p3a4_folded_batch_for_view(net, &tampered, &proof_bytes).is_err());

    // 2. Swapped statements.
    let swapped = vec![stmt1.clone(), stmt0.clone()];
    assert!(verify_p3a4_folded_batch_for_view(net, &swapped, &proof_bytes).is_err());

    // 3. Truncated & oversized proof bytes.
    assert!(verify_p3a4_folded_batch_for_view(net, &stmts2, &proof_bytes[..45]).is_err());
    assert!(
        verify_p3a4_folded_batch_for_view(net, &stmts2, &proof_bytes[..proof_bytes.len() - 1])
            .is_err()
    );
    let oversized = vec![0u8; MAX_P3A4_PROOF_BYTES + 1];
    assert!(verify_p3a4_folded_batch_for_view(net, &stmts2, &oversized).is_err());

    // 4. Wrong network (Regtest and Mainnet).
    assert!(
        verify_p3a4_folded_batch_for_view(LedgerNetwork::Regtest, &stmts2, &proof_bytes).is_err()
    );
    assert!(
        verify_p3a4_folded_batch_for_view(LedgerNetwork::Mainnet, &stmts2, &proof_bytes).is_err()
    );

    // 5. Out-of-range batch sizes (N = 0 and N = 5).
    assert!(verify_p3a4_folded_batch_for_view(net, &[], &proof_bytes).is_err());
    let five_stmts = vec![
        stmt0.clone(),
        stmt1.clone(),
        stmt0.clone(),
        stmt1.clone(),
        stmt0.clone(),
    ];
    assert!(verify_p3a4_folded_batch_for_view(net, &five_stmts, &proof_bytes).is_err());

    // 6. Tampered header root.
    let mut bad_root_hdr = proof_bytes.clone();
    bad_root_hdr[10] ^= 0x01;
    assert!(verify_p3a4_folded_batch_for_view(net, &stmts2, &bad_root_hdr).is_err());

    // Negative note membership checks:
    // Wrong wallet key.
    assert!(verify_p3a4_note_membership(
        &view1,
        &note0,
        &stmt0,
        &inc0,
        &summary.statements_merkle_root,
    )
    .is_err());
    // Wrong note amount.
    let bad_amt = PrivateNote {
        amount: 15_001,
        ..note0.clone()
    };
    assert!(verify_p3a4_note_membership(
        &view0,
        &bad_amt,
        &stmt0,
        &inc0,
        &summary.statements_merkle_root,
    )
    .is_err());
    // Wrong note asset.
    let bad_asset = PrivateNote {
        asset: 99,
        ..note0.clone()
    };
    assert!(verify_p3a4_note_membership(
        &view0,
        &bad_asset,
        &stmt0,
        &inc0,
        &summary.statements_merkle_root,
    )
    .is_err());
    // Zero-amount dummy note rejected.
    let zero_note = PrivateNote {
        amount: 0,
        salt: derive_secret_key(net, &[0x55u8; 32]),
        ..note0.clone()
    };
    assert!(verify_p3a4_note_membership(
        &view0,
        &zero_note,
        &stmt0,
        &inc0,
        &summary.statements_merkle_root,
    )
    .is_err());
    // Wrong inclusion proof (leaf 1 proof paired with stmt0).
    let inc1 = build_statement_inclusion_proof(net, &stmts2, 1).unwrap();
    assert!(verify_p3a4_note_membership(
        &view0,
        &note0,
        &stmt0,
        &inc1,
        &summary.statements_merkle_root,
    )
    .is_err());
    // Duplicate output commitment in statement rejected.
    let mut dup_stmt = stmt0.clone();
    dup_stmt.new_commitments[1] = dup_stmt.new_commitments[0];
    assert!(verify_p3a4_note_membership(
        &view0,
        &note0,
        &dup_stmt,
        &inc0,
        &summary.statements_merkle_root,
    )
    .is_err());
    // Wrong expected root rejected.
    let mut bad_root = summary.statements_merkle_root;
    bad_root[0] = (bad_root[0] + 1) % BABY_BEAR_P;
    assert!(verify_p3a4_note_membership(&view0, &note0, &stmt0, &inc0, &bad_root).is_err());
}
