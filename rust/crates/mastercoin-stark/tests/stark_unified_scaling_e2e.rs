//! Phase 2B-6 E2E and attack suite for compact claim
//! compression (`unified_compact_codec.rs`, `P3U4` codec):
//! real independent `P3I3` users are folded into ONE single
//! `UnifiedRecursiveAir` outer SHA-256-FRI proof whose
//! claims travel as compact seeds. Proves the dramatic
//! per-user byte reduction over `P3U3` at `N = 2` and that
//! `N = 4` and `N = 8` real users fit inside ONE single
//! `< 397,235 B` Bitcoin L1 Taproot reveal transaction.

use std::time::Instant;

use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P,
};
use mastercoin_stark::config::Val;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    decode_unified_compact_proof, decode_unified_recursive_proof, encode_unified_compact_proof,
    keypair_from_seed, p3u3_inner_claim_breakdown, prove_inner_private_transfer,
    prove_unified_compact_batch, prove_unified_recursive_batch,
    reconstruct_unified_compact_inners, unified_log_num_quotient_chunks,
    unified_num_quotient_chunks, unified_trace_height, verify_unified_compact_batch,
    verify_unified_recursive_batch, InputNoteWitness, OutputNoteWitness, StarkDigest,
    TransferWitness, UnifiedRecursiveAir, BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
    MAX_COMPACT_PROOF_BYTES, P3U4_MAGIC, UNIFIED_PROOF_MAGIC,
};
use p3_field::PrimeCharacteristicRing;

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
fn compact_n2_byte_breakdown_and_exact_reconstruction() {
    let net = LedgerNetwork::Signet;
    let (stmt1, proof1) = sample_shield_proof(net, 0x41, 50_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x42, 75_000);
    let entries = vec![(stmt1.clone(), proof1), (stmt2.clone(), proof2)];
    let statements = vec![stmt1.clone(), stmt2.clone()];

    let p3u3_bytes = prove_unified_recursive_batch(net, &entries).unwrap();
    let t_prove = Instant::now();
    let p3u4_bytes = prove_unified_compact_batch(net, &entries).unwrap();
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(&p3u4_bytes[..4], &P3U4_MAGIC);

    let decoded3 = decode_unified_recursive_proof(&p3u3_bytes).unwrap();
    let decoded4 = decode_unified_compact_proof(&p3u4_bytes).unwrap();
    assert_eq!(decoded4.network, net);
    assert_eq!(decoded4.inners.len(), 2);
    assert_eq!(
        encode_unified_compact_proof(&decoded4).unwrap(),
        p3u4_bytes,
        "P3U4 codec must be canonical"
    );

    // Exact audit of every P3U3 sub-component per user.
    let mut audit_total = 0usize;
    for (i, inner) in decoded3.inners.iter().enumerate() {
        let b = p3u3_inner_claim_breakdown(inner);
        audit_total += b.total_bytes;
        eprintln!(
            "[Phase 2B-6 Audit] user{i}: sponge={} B, ood={} B (constraints={} F_p5), fri={} B, merkle={} B, total_claim={} B",
            b.sponge_bytes,
            b.ood_bytes,
            inner.ood.constraints.len(),
            b.fri_bytes,
            b.merkle_bytes,
            b.total_bytes
        );
        assert_eq!(
            b.sponge_bytes + b.ood_bytes + b.fri_bytes + b.merkle_bytes,
            b.total_bytes
        );
    }
    // Header (42 B) + audited claims + outer length prefix
    // (4 B) + outer proof must tile the whole P3U3 payload.
    assert_eq!(
        42 + audit_total + 4 + decoded3.outer_proof.len(),
        p3u3_bytes.len(),
        "audit must account for every P3U3 byte"
    );

    // Reconstruction must reproduce the EXACT P3U3 claim set.
    let reconstructed =
        reconstruct_unified_compact_inners(net, &statements, &decoded4).unwrap();
    assert_eq!(
        reconstructed, decoded3.inners,
        "P3U4 seeds must reconstruct the exact P3U3 claims"
    );

    let compact_claims = p3u4_bytes.len() - decoded4.outer_proof.len() - 4 - 42;
    let p3u3_claims = p3u3_bytes.len() - decoded3.outer_proof.len() - 4 - 42;
    let t_ver = Instant::now();
    verify_unified_compact_batch(net, &statements, &p3u4_bytes).unwrap();
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
    verify_unified_recursive_batch(net, &statements, &p3u3_bytes).unwrap();

    eprintln!(
        "[Phase 2B-6 Compact] N=2: P3U3 claims={} B ({} B/user), P3U4 compact_claims={} B ({} B/user), outer_P3U3={} B, outer_P3U4={} B, total_P3U3={} B, total_P3U4={} B, prove={:.1} ms, verify={:.2} ms",
        p3u3_claims,
        p3u3_claims / 2,
        compact_claims,
        compact_claims / 2,
        decoded3.outer_proof.len(),
        decoded4.outer_proof.len(),
        p3u3_bytes.len(),
        p3u4_bytes.len(),
        prove_ms,
        ver_ms
    );
    assert!(
        compact_claims * 5 < p3u3_claims * 3,
        "compact claims {} B must be < 60% of P3U3 claims {} B",
        compact_claims,
        p3u3_claims
    );
    assert!(
        compact_claims / 2 < p3u3_claims / 2,
        "per-user compact bytes must shrink dramatically"
    );
    assert!(p3u4_bytes.len() < p3u3_bytes.len());
    assert!(p3u4_bytes.len() < BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES);
}

#[test]
fn compact_scaling_n4_and_n8_fit_one_taproot_reveal() {
    let net = LedgerNetwork::Signet;
    let mut entries = Vec::new();
    let mut statements = Vec::new();
    for i in 0..8u8 {
        let (stmt, proof) = sample_shield_proof(net, 0x61 + i, 10_000 + u64::from(i) * 7_500);
        statements.push(stmt.clone());
        entries.push((stmt, proof));
    }

    for n in [4usize, 8] {
        let t_prove = Instant::now();
        let p3u4_bytes = prove_unified_compact_batch(net, &entries[..n]).unwrap();
        let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;
        let decoded = decode_unified_compact_proof(&p3u4_bytes).unwrap();
        let outer_bytes = decoded.outer_proof.len();
        let compact_claims = p3u4_bytes.len() - outer_bytes - 4 - 42;
        assert_eq!(decoded.inners.len(), n);

        // log_q must stay pinned (8 hiding quotient chunks).
        let reconstructed =
            reconstruct_unified_compact_inners(net, &statements[..n], &decoded).unwrap();
        let height = unified_trace_height(&reconstructed).unwrap();
        let air = UnifiedRecursiveAir::new(&reconstructed).unwrap();
        let log_q = unified_log_num_quotient_chunks(&air, height).unwrap();
        assert!(log_q <= 2, "log_q must stay <= 2, got {log_q}");
        assert_eq!(unified_num_quotient_chunks(log_q), 8);

        let t_ver = Instant::now();
        verify_unified_compact_batch(net, &statements[..n], &p3u4_bytes).unwrap();
        let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

        let vb_per_user = p3u4_bytes.len() as f64 / 4.0 / n as f64;
        eprintln!(
            "[Phase 2B-6 Scaling] N={}: outer_stark_proof={} B, compact_claims={} B, total_P3U4={} B, cap={} B, vB/user={:.1}, prove_ms={:.1}, verify_ms={:.2}, log_q={}",
            n,
            outer_bytes,
            compact_claims,
            p3u4_bytes.len(),
            BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
            vb_per_user,
            prove_ms,
            ver_ms,
            log_q
        );
        assert!(
            p3u4_bytes.len() < BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
            "N={} total P3U4 {} B must fit one Taproot reveal under {} B",
            n,
            p3u4_bytes.len(),
            BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES
        );
    }
}

#[test]
fn compact_rejects_tampering_truncation_and_replay_attacks() {
    let net = LedgerNetwork::Signet;
    let (stmt1, proof1) = sample_shield_proof(net, 0x51, 40_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x52, 60_000);
    let statements = vec![stmt1.clone(), stmt2.clone()];
    let agg = prove_unified_compact_batch(
        net,
        &[(stmt1.clone(), proof1), (stmt2.clone(), proof2)],
    )
    .unwrap();
    verify_unified_compact_batch(net, &statements, &agg).unwrap();
    let decoded = decode_unified_compact_proof(&agg).unwrap();

    // Tampered compact claim bytes: one byte inside the
    // first seed's opened trace, one inside a FRI sibling,
    // and one inside a Merkle sibling digest.
    for offset in [200usize, agg.len() / 2, agg.len() - decoded.outer_proof.len() - 100] {
        let mut tampered = agg.clone();
        tampered[offset] ^= 0xFF;
        assert!(
            verify_unified_compact_batch(net, &statements, &tampered).is_err(),
            "tampered compact byte at {offset} must fail"
        );
    }
    // Tampered outer proof bytes.
    let mut t_outer = decoded.clone();
    let mid = t_outer.outer_proof.len() / 2;
    t_outer.outer_proof[mid] ^= 0xFF;
    assert!(
        verify_unified_compact_batch(
            net,
            &statements,
            &encode_unified_compact_proof(&t_outer).unwrap()
        )
        .is_err(),
        "tampered outer proof must fail"
    );
    // Swapped compact seeds (claims of user 2 under user 1).
    let mut t_swap = decoded.clone();
    t_swap.inners.swap(0, 1);
    assert_eq!(
        verify_unified_compact_batch(
            net,
            &statements,
            &encode_unified_compact_proof(&t_swap).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "swapped compact seeds must fail"
    );
    // Tampered seed field via the struct: a FRI initial.
    let mut t_init = decoded.clone();
    t_init.inners[0].fold_initials[0] += mastercoin_stark::config::Challenge::ONE;
    assert!(
        verify_unified_compact_batch(
            net,
            &statements,
            &encode_unified_compact_proof(&t_init).unwrap()
        )
        .is_err(),
        "tampered FRI initial must fail"
    );
    // Tampered Merkle leaf.
    let mut t_leaf = decoded.clone();
    t_leaf.inners[0].merkle_openings[0].leaf[0] += Val::ONE;
    assert!(
        verify_unified_compact_batch(
            net,
            &statements,
            &encode_unified_compact_proof(&t_leaf).unwrap()
        )
        .is_err(),
        "tampered Merkle leaf must fail"
    );

    // Codec fuzzing: truncation, trailing, magic, version.
    assert!(verify_unified_compact_batch(net, &statements, &agg[..agg.len() - 1]).is_err());
    assert!(verify_unified_compact_batch(net, &statements, &agg[..agg.len() / 2]).is_err());
    assert!(decode_unified_compact_proof(&agg[..8]).is_err());
    let mut trailing = agg.clone();
    trailing.push(0);
    assert_eq!(
        verify_unified_compact_batch(net, &statements, &trailing).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "trailing byte must fail"
    );
    let mut bad_magic = agg.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        verify_unified_compact_batch(net, &statements, &bad_magic).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "bad magic must fail"
    );
    let mut bad_version = agg.clone();
    bad_version[4] = 0xFF;
    assert_eq!(
        decode_unified_compact_proof(&bad_version).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "bad version must fail"
    );
    let mut bad_len = agg.clone();
    bad_len[38..42].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decode_unified_compact_proof(&bad_len).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "corrupted length must fail"
    );
    assert_eq!(
        verify_unified_compact_batch(net, &statements, &vec![0u8; MAX_COMPACT_PROOF_BYTES + 1])
            .unwrap_err(),
        LedgerError::ProofTooLarge,
        "oversize proof must fail"
    );

    // Statement swap / substitution / duplicates.
    assert_eq!(
        verify_unified_compact_batch(net, &[stmt2.clone(), stmt1.clone()], &agg).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "swapped statements must fail"
    );
    let mut bad_stmt = stmt1.clone();
    bad_stmt.delta_amount += 1;
    assert_eq!(
        verify_unified_compact_batch(net, &[bad_stmt, stmt2.clone()], &agg).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "substituted statement must fail"
    );
    assert_eq!(
        verify_unified_compact_batch(net, &[stmt1.clone(), stmt1.clone()], &agg).unwrap_err(),
        LedgerError::DuplicateNullifierInTx,
        "duplicate nullifier must fail"
    );

    // Cross-network replay, Mainnet gate, and P3U3/P3U4
    // domain separation in both directions.
    assert_eq!(
        verify_unified_compact_batch(LedgerNetwork::Regtest, &statements, &agg).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "cross-network replay must fail"
    );
    assert_eq!(
        verify_unified_compact_batch(LedgerNetwork::Mainnet, &statements, &agg).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "Mainnet verifier gate must fail"
    );
    assert_eq!(
        prove_unified_compact_batch(LedgerNetwork::Mainnet, &[(stmt1.clone(), Vec::new())])
            .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "Mainnet prover gate must fail"
    );
    assert_eq!(&agg[..4], &P3U4_MAGIC);
    let mut as_p3u3 = agg.clone();
    as_p3u3[..4].copy_from_slice(&UNIFIED_PROOF_MAGIC);
    assert!(
        verify_unified_recursive_batch(net, &statements, &as_p3u3).is_err(),
        "P3U4 payload must never verify as P3U3"
    );
    assert!(
        decode_unified_compact_proof(&as_p3u3).is_err(),
        "relabeled P3U4 payload must fail compact decode"
    );
}