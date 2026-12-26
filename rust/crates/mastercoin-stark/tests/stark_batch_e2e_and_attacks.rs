//! End-to-end integration, real size/timing measurements, and
//! adversarial attack suite for `BatchTransferAir` (`MCPT` v2,
//! slice 2A-2) + `LedgerState::apply_private_batch` (slice 2A-1).

use std::time::Instant;

use mastercoin_ledger_core::{
    batch_funding_id, AccountId, DepositProof, DepositVerifier, L1ExitProof, L1ExitVerifier,
    LedgerError, LedgerNetwork, LedgerState, PrivateBatchEntry, PrivateDeltaMode,
    PrivateTransferBatch, PrivateTransferStatement, ShieldAuth, Signature, SignatureVerifier,
    Transition, TransitionKind, WalRecord, WalSink, BABY_BEAR_P, MAX_STARK_BATCH_PROOF_BYTES,
    MIN_L1_CONFIRMATIONS,
};
use mastercoin_stark::batch_codec::{
    decode_batch_proof, parse_batch_proof_degree_bits, with_batch_proof_degree_bits,
};
use mastercoin_stark::params::expected_batch_proof_degree_bits;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    keypair_from_seed, prove_private_batch, prove_private_transfer, verify_batch_stark_proof,
    verify_stark_proof, BatchTransferInput, InputNoteWitness, NoteTree, OutputNoteWitness,
    Plonky3PrivateVerifier, StarkDigest, TransferWitness,
};

struct AcceptAllSigs;
impl SignatureVerifier for AcceptAllSigs {
    fn verify(&self, _account: &AccountId, _message: &[u8], _signature: &Signature) -> bool {
        true
    }
}

struct AcceptAllDeposits;
impl DepositVerifier for AcceptAllDeposits {
    fn verify_deposit(&self, _proof: &DepositProof) -> Result<(), LedgerError> {
        Ok(())
    }
}

struct RejectAllExits;
impl L1ExitVerifier for RejectAllExits {
    fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
        Err(LedgerError::BadSignature)
    }
}

#[derive(Default)]
struct VecWal {
    bytes: Vec<u8>,
    records: Vec<WalRecord>,
}

impl WalSink for VecWal {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        let enc = record.encode()?;
        self.bytes.extend_from_slice(&enc);
        self.records.push(record.clone());
        Ok(())
    }
}

fn entry_from_stmt(
    stmt: &PrivateTransferStatement,
    root_idx: u8,
    shield_auth: Option<ShieldAuth>,
    encrypted_memos: Vec<u8>,
) -> PrivateBatchEntry {
    PrivateBatchEntry {
        asset: stmt.asset,
        mode: stmt.mode,
        delta_amount: stmt.delta_amount,
        bound_account: stmt.bound_account,
        root_idx,
        nullifiers: stmt.nullifiers,
        new_commitments: stmt.new_commitments,
        shield_auth,
        encrypted_memos,
    }
}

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

/// Build `n` distinct Shield items on `network` against `root`.
fn make_shield_batch(
    network: LedgerNetwork,
    root: [u8; 32],
    asset: u32,
    n: usize,
) -> Vec<BatchTransferInput> {
    let (_sk, pk) = keypair_from_seed(network, &[0x42; 32]);
    let acct: AccountId = [0x02; 33];
    (0..n)
        .map(|i| {
            let base = (i as u32 + 1) * 10;
            let amt = 10_000 + i as u64;
            let witness = TransferWitness {
                inputs: [
                    InputNoteWitness::dummy(digest_seed(base), digest_seed(base + 1)),
                    InputNoteWitness::dummy(digest_seed(base + 2), digest_seed(base + 3)),
                ],
                outputs: [
                    OutputNoteWitness {
                        amount: amt - 1,
                        pk_hash: pk,
                        salt: digest_seed(base + 4),
                    },
                    OutputNoteWitness {
                        amount: 1,
                        pk_hash: pk,
                        salt: digest_seed(base + 5),
                    },
                ],
            };
            BatchTransferInput {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: amt,
                bound_account: Some(acct),
                merkle_root: root,
                witness,
            }
        })
        .collect()
}

/// Approximate Taproot reveal vBytes for a batch wire payload (`STARK-BATCHING-DESIGN §2`).
fn approx_reveal_vbytes(proof_bytes: usize, n: usize, pure_transfers: bool) -> f64 {
    let entry_bytes = if pure_transfers { 136 } else { 242 };
    let wire_bytes = 46 + proof_bytes + n * entry_bytes;
    // Taproot script-path witness discount (1/4 weight) + ~153 vB overhead.
    (wire_bytes as f64) * 0.252 + 153.0
}

#[test]
fn batch_n1_n2_n5_honest_prove_verify_and_compact_savings() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();

    for &n in &[1usize, 2, 5] {
        let items = make_shield_batch(net, root, 31, n);
        let t0 = Instant::now();
        let (stmts, proof_bytes) = prove_private_batch(net, &[root], &items).unwrap();
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        verify_batch_stark_proof(net, &[root], &stmts, &proof_bytes).unwrap();
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

        // Compare compact P3B2 size vs bincode fixint size of the exact same StarkProof.
        let decoded = decode_batch_proof(&proof_bytes).unwrap();
        let bincode_len = bincode::serialize(&decoded).unwrap().len();
        assert!(
            proof_bytes.len() < bincode_len,
            "P3B2 compact codec ({}) must strictly beat bincode ({})",
            proof_bytes.len(),
            bincode_len
        );

        let rev_vb = approx_reveal_vbytes(proof_bytes.len(), n, true);
        eprintln!(
            "[BatchTransferAir] N={n}: P3B2={} B (vs bincode={} B, saved {} B), ~{:.0} vB ({:.1} vB/tx), prove={:.1} ms, verify={:.2} ms",
            proof_bytes.len(),
            bincode_len,
            bincode_len - proof_bytes.len(),
            rev_vb,
            rev_vb / (n as f64),
            prove_ms,
            verify_ms,
        );

        // N=1 must beat PR #767's 238,958 B wire by > 2.7x!
        if n == 1 {
            assert!(
                proof_bytes.len() < 90_000,
                "N=1 BatchTransferAir proof ({} B) must be < 90 KB (~2.8x smaller than v1 238.6 KB)",
                proof_bytes.len()
            );
        }
        assert_eq!(
            parse_batch_proof_degree_bits(&proof_bytes),
            expected_batch_proof_degree_bits(n)
        );
    }

    // Mandatory hiding PCS non-determinism: two proofs of identical witness must differ.
    let items = make_shield_batch(net, root, 31, 1);
    let (_s1, p1) = prove_private_batch(net, &[root], &items).unwrap();
    let (_s2, p2) = prove_private_batch(net, &[root], &items).unwrap();
    assert_ne!(p1, p2, "HidingFriPcs proofs of same witness must be randomized");
}

#[test]
fn batch_mixed_shield_transfer_unshield_ledger_e2e_and_wal_replay() {
    let net = LedgerNetwork::Signet;
    let verifier = Plonky3PrivateVerifier;
    let mut state = LedgerState::with_network(net);
    let mut wal = VecWal::default();

    let (sk_a, pk_a) = keypair_from_seed(net, &[0x11; 32]);
    let (sk_b, pk_b) = keypair_from_seed(net, &[0x22; 32]);
    let acct_a: AccountId = [0x02; 33];
    let acct_b: AccountId = [0x03; 33];

    // Step 1: Credit transparent L1 deposits for acct_a (200_000) and acct_b (50_000).
    let txid0 = [0xaa; 32];
    let dep0 = batch_funding_id(&txid0, 0, 0);
    let dep1 = batch_funding_id(&txid0, 0, 1);
    state
        .apply_transition(
            &Transition::PegInCredit {
                proof: DepositProof {
                    deposit_id: dep0,
                    account: acct_a,
                    asset: 31,
                    amount: 200_000,
                    l1_height: 100,
                    l1_confirmations: MIN_L1_CONFIRMATIONS,
                },
                exit_precommitment: None,
            },
            &AcceptAllSigs,
            &AcceptAllDeposits,
            &RejectAllExits,
            &mut wal,
        )
        .unwrap();
    state
        .apply_transition(
            &Transition::PegInCredit {
                proof: DepositProof {
                    deposit_id: dep1,
                    account: acct_b,
                    asset: 31,
                    amount: 50_000,
                    l1_height: 100,
                    l1_confirmations: MIN_L1_CONFIRMATIONS,
                },
                exit_precommitment: None,
            },
            &AcceptAllSigs,
            &AcceptAllDeposits,
            &RejectAllExits,
            &mut wal,
        )
        .unwrap();

    // Step 2: First batch (N=1 Shield of 150_000 -> notes 100_000 + 50_000) against empty root.
    let root0 = empty_root(net).to_bytes();
    let salt_a = digest_seed(500);
    let salt_b = digest_seed(501);
    let seed_wit = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(digest_seed(502), digest_seed(503)),
            InputNoteWitness::dummy(digest_seed(504), digest_seed(505)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 100_000,
                pk_hash: pk_a,
                salt: salt_a,
            },
            OutputNoteWitness {
                amount: 50_000,
                pk_hash: pk_b,
                salt: salt_b,
            },
        ],
    };
    let (stmts1, proof1) = prove_private_batch(
        net,
        &[root0],
        &[BatchTransferInput {
            asset: 31,
            mode: PrivateDeltaMode::Shield,
            delta_amount: 150_000,
            bound_account: Some(acct_a),
            merkle_root: root0,
            witness: seed_wit.clone(),
        }],
    )
    .unwrap();

    let batch1 = PrivateTransferBatch {
        roots: vec![root0],
        entries: vec![entry_from_stmt(
            &stmts1[0],
            0,
            Some(ShieldAuth {
                from: acct_a,
                nonce: 0,
                signature: [0x55; 64],
            }),
            b"batch1-seed".to_vec(),
        )],
        stark_proof: proof1,
    };
    let receipt1 = state
        .apply_private_batch(&batch1, &AcceptAllSigs, &verifier, &mut wal)
        .unwrap();
    assert_eq!(receipt1.kind, TransitionKind::PrivateBatch);
    assert_eq!(state.shielded_supply(31), 150_000);
    assert_eq!(state.note_count(), 2);

    // Mirror note tree to get snapshot root1 + Merkle paths.
    let mut tree = NoteTree::new(net);
    let idx0 = tree.push(seed_wit.outputs[0].commitment(net, 31));
    let idx1 = tree.push(seed_wit.outputs[1].commitment(net, 31));
    let root1 = tree.root().to_bytes();
    assert_eq!(state.current_note_root(), Some(root1));
    let (pb0, sib0) = tree.path(idx0);
    let (pb1, sib1) = tree.path(idx1);

    // Step 3: Second batch (N=3 mixed: Shield 25_000 under root0, Transfer 100_000 under root1,
    // Unshield 40_000 under root1) — tests multi-root table (R=2) + all 3 modes in ONE proof!
    let w_shield = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(digest_seed(600), digest_seed(601)),
            InputNoteWitness::dummy(digest_seed(602), digest_seed(603)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 20_000,
                pk_hash: pk_b,
                salt: digest_seed(604),
            },
            OutputNoteWitness {
                amount: 5_000,
                pk_hash: pk_a,
                salt: digest_seed(605),
            },
        ],
    };
    let w_xfer = TransferWitness {
        inputs: [
            InputNoteWitness {
                is_dummy: false,
                amount: 100_000,
                secret_key: sk_a,
                salt: salt_a,
                path_bits: pb0,
                siblings: sib0,
            },
            InputNoteWitness::dummy(digest_seed(610), digest_seed(611)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 65_536,
                pk_hash: pk_b,
                salt: digest_seed(612),
            },
            OutputNoteWitness {
                amount: 34_464,
                pk_hash: pk_a,
                salt: digest_seed(613),
            },
        ],
    };
    let w_unshield = TransferWitness {
        inputs: [
            InputNoteWitness {
                is_dummy: false,
                amount: 50_000,
                secret_key: sk_b,
                salt: salt_b,
                path_bits: pb1,
                siblings: sib1,
            },
            InputNoteWitness::dummy(digest_seed(620), digest_seed(621)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 10_000,
                pk_hash: pk_b,
                salt: digest_seed(622),
            },
            OutputNoteWitness {
                amount: 0,
                pk_hash: pk_a,
                salt: digest_seed(623),
            },
        ],
    };

    let roots = vec![root0, root1];
    let items2 = vec![
        BatchTransferInput {
            asset: 31,
            mode: PrivateDeltaMode::Shield,
            delta_amount: 25_000,
            bound_account: Some(acct_b),
            merkle_root: root0,
            witness: w_shield,
        },
        BatchTransferInput {
            asset: 31,
            mode: PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            merkle_root: root1,
            witness: w_xfer,
        },
        BatchTransferInput {
            asset: 31,
            mode: PrivateDeltaMode::Unshield,
            delta_amount: 40_000,
            bound_account: Some(acct_a),
            merkle_root: root1,
            witness: w_unshield,
        },
    ];
    let (stmts2, proof2) = prove_private_batch(net, &roots, &items2).unwrap();
    let batch2 = PrivateTransferBatch {
        roots: roots.clone(),
        entries: vec![
            entry_from_stmt(
                &stmts2[0],
                0,
                Some(ShieldAuth {
                    from: acct_b,
                    nonce: 0,
                    signature: [0x66; 64],
                }),
                vec![],
            ),
            entry_from_stmt(&stmts2[1], 1, None, vec![]),
            entry_from_stmt(&stmts2[2], 1, None, vec![]),
        ],
        stark_proof: proof2,
    };

    let prev_roots_len = state.valid_merkle_root_count();
    state
        .apply_private_batch(&batch2, &AcceptAllSigs, &verifier, &mut wal)
        .unwrap();
    // Net shielded supply: 150_000 + 25_000 - 40_000 = 135_000.
    assert_eq!(state.shielded_supply(31), 135_000);
    assert_eq!(state.note_count(), 8);
    // Snapshot-root invariant: batch pushes EXACTLY ONE new root (not 2*N = 6!).
    assert_eq!(state.valid_merkle_root_count(), prev_roots_len + 1);
    assert_eq!(state.balance_of(&acct_a, 31), 50_000 + 40_000);
    assert_eq!(state.balance_of(&acct_b, 31), 25_000);

    // Deterministic WAL 0x0b replay must reproduce identical state!
    let replayed =
        LedgerState::replay_for_network_with_private(&wal.bytes, net, &verifier).unwrap();
    assert_eq!(replayed.shielded_supply(31), state.shielded_supply(31));
    assert_eq!(replayed.note_count(), state.note_count());
    assert_eq!(replayed.current_note_root(), state.current_note_root());
    assert_eq!(replayed.valid_merkle_root_count(), state.valid_merkle_root_count());
    assert_eq!(replayed.balance_of(&acct_a, 31), state.balance_of(&acct_a, 31));
    assert_eq!(replayed.balance_of(&acct_b, 31), state.balance_of(&acct_b, 31));
}

#[test]
fn attack_mainnet_and_cross_network_and_cross_version_refused() {
    let root_signet = empty_root(LedgerNetwork::Signet).to_bytes();
    let root_main = empty_root(LedgerNetwork::Mainnet).to_bytes();
    let items_main = make_shield_batch(LedgerNetwork::Mainnet, root_main, 31, 1);
    assert_eq!(
        prove_private_batch(LedgerNetwork::Mainnet, &[root_main], &items_main).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    let items = make_shield_batch(LedgerNetwork::Signet, root_signet, 31, 1);
    let (stmts, batch_proof) = prove_private_batch(LedgerNetwork::Signet, &[root_signet], &items).unwrap();

    // Mainnet verifier refuses.
    assert_eq!(
        verify_batch_stark_proof(LedgerNetwork::Mainnet, &[root_signet], &stmts, &batch_proof)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    // Cross-network replay (Signet -> Regtest / Testnet) refuses.
    assert_eq!(
        verify_batch_stark_proof(LedgerNetwork::Regtest, &[root_signet], &stmts, &batch_proof)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_batch_stark_proof(LedgerNetwork::Testnet, &[root_signet], &stmts, &batch_proof)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Cross-version domain separation: v2 batch proof must NOT verify as v1, and v1 proof must NOT verify as v2!
    assert_eq!(
        verify_stark_proof(LedgerNetwork::Signet, &stmts[0], &batch_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let (v1_stmt, v1_proof) = prove_private_transfer(
        LedgerNetwork::Signet,
        items[0].asset,
        items[0].mode,
        items[0].delta_amount,
        items[0].bound_account,
        items[0].merkle_root,
        &items[0].witness,
    )
    .unwrap();
    assert_eq!(
        verify_batch_stark_proof(LedgerNetwork::Signet, &[root_signet], &[v1_stmt], &v1_proof)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}

#[test]
fn attack_tampered_statements_ordering_and_degree_bits_refused() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    let items = make_shield_batch(net, root, 31, 2);
    let (stmts, proof) = prove_private_batch(net, &[root], &items).unwrap();
    verify_batch_stark_proof(net, &[root], &stmts, &proof).unwrap();

    // 1. Reordering statements breaks wire-index binding.
    let swapped = vec![stmts[1].clone(), stmts[0].clone()];
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &swapped, &proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 2. Tampering nullifier, commitment, asset, or delta_amount fails.
    let mut bad_nf = stmts.clone();
    bad_nf[0].nullifiers[0][31] ^= 1;
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &bad_nf, &proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    let mut bad_cm = stmts.clone();
    bad_cm[1].new_commitments[0][31] ^= 1;
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &bad_cm, &proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    let mut bad_asset = stmts.clone();
    bad_asset[0].asset = 32;
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &bad_asset, &proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    let mut bad_delta = stmts.clone();
    bad_delta[0].delta_amount += 1;
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &bad_delta, &proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 3. Degree-bits pin: forged degree_bits (both lower and higher) refused before Plonky3.
    let expected = expected_batch_proof_degree_bits(2).unwrap();
    for forged in [expected - 1, expected + 1, 0, 255] {
        let mutated = with_batch_proof_degree_bits(&proof, forged).unwrap();
        assert_eq!(
            verify_batch_stark_proof(net, &[root], &stmts, &mutated).unwrap_err(),
            LedgerError::InvalidStarkProof
        );
    }

    // 4. Duplicate roots or missing root refused.
    assert_eq!(
        verify_batch_stark_proof(net, &[root, root], &stmts, &proof).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
    let other_root = empty_root(LedgerNetwork::Regtest).to_bytes();
    assert_eq!(
        verify_batch_stark_proof(net, &[other_root], &stmts, &proof).unwrap_err(),
        LedgerError::UnknownMerkleRoot
    );
}

#[test]
fn attack_codec_fuzz_truncation_trailing_noncanonical_oversize_and_oom_refused() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    let items = make_shield_batch(net, root, 31, 1);
    let (stmts, proof) = prove_private_batch(net, &[root], &items).unwrap();

    // Oversize -> ProofTooLarge.
    let oversize = vec![0u8; MAX_STARK_BATCH_PROOF_BYTES + 1];
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &stmts, &oversize).unwrap_err(),
        LedgerError::ProofTooLarge
    );

    // Trailing byte refused.
    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &stmts, &trailing).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Truncated proof refused.
    let truncated = &proof[..proof.len() - 1];
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &stmts, truncated).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Bad magic refused.
    let mut bad_magic = proof.clone();
    bad_magic[3] = b'1';
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &stmts, &bad_magic).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Non-canonical BabyBear word (>= BABY_BEAR_P) in ood_pow_witness (bytes 5..9) refused.
    let mut non_canon = proof.clone();
    non_canon[5..9].copy_from_slice(&BABY_BEAR_P.to_le_bytes());
    assert_eq!(
        decode_batch_proof(&non_canon).err(),
        Some(LedgerError::NonCanonicalFieldEncoding)
    );

    // Crafted huge u16 counts cannot OOM or panic.
    let mut bomb = vec![0xffu8; 64];
    bomb[0..4].copy_from_slice(b"P3B2");
    bomb[4] = 10;
    bomb[5..9].copy_from_slice(&0u32.to_le_bytes());
    assert!(decode_batch_proof(&bomb).is_err());

    // Single-bit flip in interior of proof fails verification cleanly (no panic).
    let mut flipped = proof.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(verify_batch_stark_proof(net, &[root], &stmts, &flipped).is_err());

    // Valid-header P3B2 zero-width OOM bombs (bypassing multiplicative ensure_bytes)
    // must be rejected immediately without allocating huge nested Vecs.
    let valid_prefix = || {
        // magic(4) + degree_bits(1) + ood_pow(4) + 3 caps(96) + trace_local/next(2*WIDTH*20)
        // + num_chunks=0(1) + chunk_cols=0(1) + random_evals(NUM_RANDOM_CODEWORDS*20)
        // + num_rand_rounds=0(1) + batch_pow(4) + num_commits=0(1) + num_pows=0(1)
        let mut b = Vec::new();
        b.extend_from_slice(b"P3B2");
        b.push(10); // degree_bits
        b.extend_from_slice(&0u32.to_le_bytes()); // ood_pow
        b.extend_from_slice(&[0u8; 32 * 3]); // 3 caps
        // trace_local + trace_next: use the exact prefix bytes from a real proof up to num_chunks
        let trace_evals_end = 4 + 1 + 4 + 96 + (mastercoin_stark::batch_air::WIDTH * 2 * 20);
        b.extend_from_slice(&proof[4 + 1 + 4 + 96..trace_evals_end]);
        b.push(0); // num_chunks = 0
        b.push(0); // chunk_cols = 0
        b.extend_from_slice(&vec![0u8; mastercoin_stark::params::NUM_RANDOM_CODEWORDS * 20]);
        b.push(0); // num_rand_rounds = 0
        b.extend_from_slice(&0u32.to_le_bytes()); // batch_pow_witness
        b.push(0); // num_commits = 0
        b.push(0); // num_pows = 0
        b
    };

    // Bomb 1: input_openings zero-width bomb (num_queries=65535, num_mats=255, mat_widths=[0; 255]).
    let mut bomb_input = valid_prefix();
    bomb_input.push(1); // num_input_batches = 1
    bomb_input.extend_from_slice(&u16::MAX.to_le_bytes()); // num_queries = 65535
    bomb_input.push(255); // num_mats = 255
    bomb_input.extend_from_slice(&[0u8; 255 * 2]); // mat_widths = [0u16; 255]
    bomb_input.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_batch_proof(&bomb_input).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Bomb 2: input_openings with valid num_queries=26, num_mats=1, mat_widths=[0] (zero inner width).
    let mut bomb_input_zero_w = valid_prefix();
    bomb_input_zero_w.push(1); // num_input_batches = 1
    bomb_input_zero_w.extend_from_slice(&26u16.to_le_bytes()); // num_queries = 26
    bomb_input_zero_w.push(1); // num_mats = 1
    bomb_input_zero_w.extend_from_slice(&0u16.to_le_bytes()); // mat_widths = [0]
    bomb_input_zero_w.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_batch_proof(&bomb_input_zero_w).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Bomb 3: commit_phase_openings zero-sibling bomb (num_queries=65535, sib_per_q=0).
    let mut bomb_commit = valid_prefix();
    bomb_commit.push(0); // num_input_batches = 0
    bomb_commit.push(1); // num_commit_steps = 1
    bomb_commit.extend_from_slice(&u16::MAX.to_le_bytes()); // num_queries = 65535
    bomb_commit.push(0); // sib_per_q = 0
    bomb_commit.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_batch_proof(&bomb_commit).err(),
        Some(LedgerError::InvalidStarkProof)
    );

    // Bomb 4: read_hiding_multiproof zero-mats bomb (num_queries=65535, num_mats=0).
    let mut bomb_hiding = valid_prefix();
    bomb_hiding.push(1); // num_input_batches = 1
    bomb_hiding.extend_from_slice(&0u16.to_le_bytes()); // input num_queries = 0
    bomb_hiding.push(0); // input num_mats = 0
    bomb_hiding.extend_from_slice(&u16::MAX.to_le_bytes()); // hiding num_queries = 65535
    bomb_hiding.push(0); // hiding num_mats = 0
    bomb_hiding.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_batch_proof(&bomb_hiding).err(),
        Some(LedgerError::InvalidStarkProof)
    );
}

#[test]
fn attack_intra_batch_duplicates_and_statement_shape_refused() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    let mut items = make_shield_batch(net, root, 31, 2);
    // Duplicate input dummy keys/salts -> duplicate nullifier across batch entries.
    items[1].witness.inputs[0] = items[0].witness.inputs[0].clone();
    assert_eq!(
        prove_private_batch(net, &[root], &items).unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );

    // Build honest 2-tx batch, then forge duplicate nullifier / commitment / bad mode at verifier.
    let honest_items = make_shield_batch(net, root, 31, 2);
    let (stmts, proof) = prove_private_batch(net, &[root], &honest_items).unwrap();

    let mut dup_nf = stmts.clone();
    dup_nf[1].nullifiers[0] = dup_nf[0].nullifiers[0];
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &dup_nf, &proof).unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );

    let mut dup_cm = stmts.clone();
    dup_cm[1].new_commitments[0] = dup_cm[0].new_commitments[0];
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &dup_cm, &proof).unwrap_err(),
        LedgerError::DuplicateNoteCommitment
    );

    // Shape-invalid statement (Transfer with non-zero delta) refused before Plonky3.
    let mut bad_shape = stmts.clone();
    bad_shape[0].mode = PrivateDeltaMode::Transfer;
    assert_eq!(
        verify_batch_stark_proof(net, &[root], &bad_shape, &proof).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
}

#[test]
#[ignore = "run explicitly in --release with -- --ignored --nocapture to measure N=1..100"]
fn bench_batch_scaling_up_to_n100() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    eprintln!("\n=== Real Measured BatchTransferAir (MCPT v2, P3B2 Compact Codec) ===");
    eprintln!("| N | Trace H | P3B2 Proof (B) | Bincode (B) | Saved (B) | Pure-Xfer vB | vB/tx | vs v1 (60,203 vB) | Prove (ms) | Verify (ms) |");
    eprintln!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for &n in &[1usize, 5, 10, 25, 50, 100] {
        let items = make_shield_batch(net, root, 31, n);
        let t0 = Instant::now();
        let (stmts, proof) = prove_private_batch(net, &[root], &items).unwrap();
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        verify_batch_stark_proof(net, &[root], &stmts, &proof).unwrap();
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let decoded = decode_batch_proof(&proof).unwrap();
        let bincode_len = bincode::serialize(&decoded).unwrap().len();
        let height = mastercoin_stark::params::batch_trace_height(n).unwrap();
        let rev_vb = approx_reveal_vbytes(proof.len(), n, true);
        let per_tx = rev_vb / (n as f64);
        let speedup = 60_203.0 / per_tx;
        eprintln!(
            "| {n} | {height} | {} | {} | {} | {:.0} | {:.1} | {:.1}x | {:.1} | {:.2} |",
            proof.len(),
            bincode_len,
            bincode_len - proof.len(),
            rev_vb,
            per_tx,
            speedup,
            prove_ms,
            verify_ms,
        );
    }
}
