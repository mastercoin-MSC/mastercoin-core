//! Slice P1 attack regressions against the Plonky3 engine
//! (fix-is-a-claim: the attacks that failed the hand-rolled
//! prover must pass here). T1-C1 witness recovery, T1-C2
//! grinding/soundness, and a conservation forgery attempt.

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P, MAX_STARK_PROOF_BYTES,
    NOTE_TREE_DEPTH,
};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::params::{
    EXTENSION_DEGREE, FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, HIDING_REQUIRED,
};
use mastercoin_stark::poseidon2::{hash_note, hash_pk};
use mastercoin_stark::{
    check_conservation_u64, keypair_from_seed, prove_private_transfer, verify_stark_proof,
    InputNoteWitness, NoteTree, OutputNoteWitness, TransferWitness,
};

const NET: LedgerNetwork = LedgerNetwork::Signet;
const ASSET: u32 = 31;

fn dg(seed: u32) -> StarkDigest {
    StarkDigest(core::array::from_fn(|i| seed.wrapping_add(i as u32 * 97 + 11) % 1_000_003 + 1))
}

/// Shield-style witness on an empty tree: two dummies in, 60+40 out.
fn shield_witness() -> (TransferWitness, [u8; 32]) {
    let tree = NoteTree::new(NET);
    let (sk_a, pk_a) = keypair_from_seed(NET, &[1u8; 32]);
    let (_sk_b, pk_b) = keypair_from_seed(NET, &[2u8; 32]);
    let _ = (sk_a, pk_a);
    let w = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(dg(101), dg(202)),
            InputNoteWitness::dummy(dg(303), dg(404)),
        ],
        outputs: [
            OutputNoteWitness { amount: 60, pk_hash: pk_b, salt: dg(505) },
            OutputNoteWitness { amount: 40, pk_hash: hash_pk(NET, &dg(606)), salt: dg(707) },
        ],
    };
    let _ = hash_note(NET, ASSET, 60, &pk_b, &dg(505));
    (w, tree.root().to_bytes())
}

fn shield_proof() -> (mastercoin_ledger_core::PrivateTransferStatement, Vec<u8>, TransferWitness) {
    let (w, root) = shield_witness();
    let acct = [2u8; 33];
    let (stmt, proof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some(acct),
        root,
        &w,
    )
    .expect("valid shield witness proves");
    (stmt, proof, w)
}

/// B-3 helpers (Gemini red-team, PR #757 Round 9): build public
/// statements and raw traces WITHOUT `statement_for_witness`, so
/// malicious witnesses reach the real AIR instead of being
/// refused by witness-level checks in <1 ms.
fn limbs_of(amounts: [u64; 4]) -> [[u32; 4]; 4] {
    core::array::from_fn(|n| {
        core::array::from_fn(|k| ((amounts[n] >> (16 * k)) & 0xFFFF) as u32)
    })
}

fn manual_statement(
    w: &TransferWitness,
    mode: PrivateDeltaMode,
    delta_amount: u64,
    bound_account: Option<[u8; 33]>,
    merkle_root: [u8; 32],
) -> mastercoin_ledger_core::PrivateTransferStatement {
    mastercoin_ledger_core::PrivateTransferStatement {
        asset: ASSET,
        mode,
        delta_amount,
        bound_account,
        merkle_root,
        nullifiers: [
            w.inputs[0].nullifier(NET, ASSET).to_bytes(),
            w.inputs[1].nullifier(NET, ASSET).to_bytes(),
        ],
        new_commitments: [
            w.outputs[0].commitment(NET, ASSET).to_bytes(),
            w.outputs[1].commitment(NET, ASSET).to_bytes(),
        ],
    }
}

/// A raw malicious trace is refused iff the real prover errors
/// on it or the real verifier rejects its proof. No mock
/// verifier and no local stand-in for the AIR anywhere here.
fn assert_raw_trace_refused(
    stmt: &mastercoin_ledger_core::PrivateTransferStatement,
    raw: &mastercoin_stark::prover::RawTraceForTest,
) {
    use mastercoin_stark::params::TRACE_HEIGHT;
    use mastercoin_stark::prover::prove_raw_trace_for_test;
    match prove_raw_trace_for_test(&raw.values, TRACE_HEIGHT, &raw.public_inputs) {
        Ok(bytes) => assert_eq!(
            verify_stark_proof(NET, stmt, &bytes),
            Err(LedgerError::InvalidStarkProof),
            "malicious raw trace produced a verifying proof"
        ),
        Err(_) => {}
    }
}

#[test]
fn valid_proof_verifies_and_fits_cap() {
    let (stmt, proof, _) = shield_proof();
    // Measured proof size (reported in the repair job report).
    println!("measured stark proof size: {} bytes (cap {})", proof.len(), MAX_STARK_PROOF_BYTES);
    assert!(proof.len() <= MAX_STARK_PROOF_BYTES, "proof {} exceeds cap", proof.len());
    verify_stark_proof(NET, &stmt, &proof).expect("valid proof verifies");
}

/// The tx-loop Pass 1 recovery, run as an attack: treat the
/// proof's opened rows as raw trace rows (as worked against the
/// hand-rolled engine) and read the witness columns straight out
/// at their AIR offsets.
fn pass1_recover_digest(
    row: &[mastercoin_stark::proof_inspect::OpenedLane],
    off: usize,
) -> Option<StarkDigest> {
    use mastercoin_stark::proof_inspect::base_value;
    let mut lanes = [0u32; 8];
    for j in 0..8 {
        lanes[j] = base_value(row.get(off + j)?)?;
    }
    Some(StarkDigest(lanes))
}

fn pass1_recover_amount(
    row: &[mastercoin_stark::proof_inspect::OpenedLane],
    note: usize,
) -> Option<u64> {
    use mastercoin_stark::air::C_LIMBS;
    use mastercoin_stark::proof_inspect::base_value;
    let mut amount = 0u64;
    for k in 0..4 {
        let limb = base_value(row.get(C_LIMBS + 4 * note + k)?)?;
        if limb >= 65536 {
            return None;
        }
        amount |= (limb as u64) << (16 * k);
    }
    Some(amount)
}

/// T1-C1: witness material must not be recoverable from the proof
/// transcript. This parses a real proof, extracts its opened
/// evaluations, and runs the actual Pass 1 recovery (read the
/// spending-key / salt / amount-limb columns out of the opened
/// rows at their AIR offsets, then check the candidates against
/// the public statement). It passes only if that recovery fails
/// to determine the witness: opened rows are out-of-domain
/// extension-field evaluations of the hiding-committed columns,
/// not trace rows, and two evaluations cannot pin a
/// degree-(< TRACE_HEIGHT) column polynomial.
#[test]
fn attack_t1c1_witness_not_recoverable_from_proof() {
    use mastercoin_stark::air::{C_SALTIN, C_SK, WIDTH};
    use mastercoin_stark::params::TRACE_HEIGHT;
    use mastercoin_stark::proof_inspect::parse_opened_evaluations;

    assert!(HIDING_REQUIRED);
    let (_s1, p1, w) = shield_proof();
    let (w2, root) = shield_witness();
    let (_s2, p2) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some([2u8; 33]),
        root,
        &w2,
    )
    .expect("second proof");
    assert_ne!(p1, p2, "hiding PCS must randomize identical witnesses");

    // Parse both proofs and pull the opened evaluations out.
    let o1 = parse_opened_evaluations(&p1).expect("proof 1 parses");
    let o2 = parse_opened_evaluations(&p2).expect("proof 2 parses");
    assert_eq!(o1.trace_local.len(), WIDTH, "one opened lane per AIR column");
    assert_eq!(o1.trace_next.len(), WIDTH);

    // Pass 1 attempt on every opened row of both proofs.
    let true_amounts = [
        w.inputs[0].amount,
        w.inputs[1].amount,
        w.outputs[0].amount,
        w.outputs[1].amount,
    ];
    for opened in [&o1, &o2] {
        for row in [&opened.trace_local, &opened.trace_next] {
            for i in 0..2 {
                if let Some(sk) = pass1_recover_digest(row, C_SK + 8 * i) {
                    assert_ne!(sk, w.inputs[i].secret_key, "Pass 1 recovered spending key {i}");
                    assert_ne!(
                        hash_pk(NET, &sk),
                        w.inputs[i].pk_hash(NET),
                        "Pass 1 candidate key {i} satisfies the public pk relation"
                    );
                }
                if let Some(salt) = pass1_recover_digest(row, C_SALTIN + 8 * i) {
                    assert_ne!(salt, w.inputs[i].salt, "Pass 1 recovered salt {i}");
                }
            }
            let recovered: Vec<Option<u64>> =
                (0..4).map(|n| pass1_recover_amount(row, n)).collect();
            assert!(
                !(0..4).all(|n| recovered[n] == Some(true_amounts[n])),
                "Pass 1 recovered all four witness amounts: {recovered:?}"
            );
            // The two hidden output amounts in particular stay hidden.
            assert!(
                recovered[2] != Some(true_amounts[2]) || recovered[3] != Some(true_amounts[3]),
                "Pass 1 recovered both output amounts: {recovered:?}"
            );
        }
    }

    // Solve attempt is underdetermined by construction: each
    // witness column is a polynomial of degree < TRACE_HEIGHT,
    // and one proof reveals it at only the two out-of-domain
    // points behind trace_local / trace_next, so infinitely many
    // columns (hence witnesses) match the transcript.
    assert!(2 < TRACE_HEIGHT);

    // Differencing two proofs of the same witness does not help:
    // hiding changes the commitments, hence the Fiat-Shamir
    // points, so the opened witness-column lanes differ.
    assert_ne!(
        o1.trace_local[C_SK..C_SK + 16],
        o2.trace_local[C_SK..C_SK + 16],
        "opened spending-key lanes must differ across proofs of one witness"
    );

    // Secondary hygiene (kept from the original suite).
    for input in w.inputs.iter() {
        for bytes in [input.secret_key.to_bytes(), input.salt.to_bytes()] {
            assert!(
                !p1.windows(32).any(|win| win == bytes),
                "witness digest bytes leak into proof transcript"
            );
        }
    }
    assert!(p1.windows(2).any(|win| win[0] != win[1]));
}

/// T1-C2: parameters meet the soundness target and forgeries refuse.
#[test]
fn attack_t1c2_parameters_and_forgery_refused() {
    assert_eq!(EXTENSION_DEGREE, 5, "extension-field challenges (spec 2.3)");
    assert!(
        FRI_NUM_QUERIES * FRI_LOG_BLOWUP + FRI_QUERY_POW_BITS >= 100,
        "query soundness + grinding must clear the 100-bit bar"
    );
    let (stmt, proof, _) = shield_proof();
    // Bit-flipped proof.
    let mut bad = proof.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert_eq!(verify_stark_proof(NET, &stmt, &bad), Err(LedgerError::InvalidStarkProof));
    // Truncated proof.
    assert_eq!(
        verify_stark_proof(NET, &stmt, &proof[..proof.len() / 2]),
        Err(LedgerError::InvalidStarkProof)
    );
    // Trailing garbage byte: canonical encoding rejects it.
    let mut padded = proof.clone();
    padded.push(0);
    assert_eq!(verify_stark_proof(NET, &stmt, &padded), Err(LedgerError::InvalidStarkProof));
    // Cross-network replay.
    assert_eq!(
        verify_stark_proof(LedgerNetwork::Regtest, &stmt, &proof),
        Err(LedgerError::InvalidStarkProof)
    );
    // Statement substitution (unshield-style hijack on the delta).
    let mut forged = stmt.clone();
    forged.delta_amount = 99;
    assert_eq!(verify_stark_proof(NET, &forged, &proof), Err(LedgerError::InvalidStarkProof));
}

/// Conservation forgery: minting unbacked output never proves.
#[test]
fn attack_conservation_forgery_mint_refused() {
    let (mut w, root) = shield_witness();
    w.outputs[0].amount = 61; // 61 + 40 != 0 + 0 + 100
    let res = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some([2u8; 33]),
        root,
        &w,
    );
    assert!(res.is_err(), "conservation forgery must never produce a proof");
    // Dummy carrying value is the same forgery from the other side.
    let (mut w, root) = shield_witness();
    w.inputs[0].amount = 500;
    assert!(prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        100,
        Some([2u8; 33]),
        root,
        &w,
    )
    .is_err());

    // B-3 (Gemini red-team, PR #757 Round 9): the same mint as a
    // RAW 128-row trace that bypasses `statement_for_witness`.
    // Outputs 61 + 40 against a shield delta of 100, with note
    // commitments, nullifiers, and limb range checks all honest
    // for those amounts, so the carry-ripple conservation
    // equations are the only AIR constraints that can refuse it:
    // deleting the conservation block in `TransferAir::eval`
    // makes this trace prove and verify, failing this test.
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (mut w, root) = shield_witness();
    w.outputs[0].amount = 61; // 61 + 40 != 0 + 0 + 100
    let stmt = manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([0, 0, 61, 40]),
        [0, 0, 0],
    )
    .expect("raw mint trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// One real input note of `in_amount` (in a fresh tree) plus a
/// dummy, spent to `out_amounts`.
fn spend_witness(in_amount: u64, out_amounts: [u64; 2]) -> (TransferWitness, [u8; 32]) {
    let mut tree = NoteTree::new(NET);
    let (sk, _pk) = keypair_from_seed(NET, &[7u8; 32]);
    let (_sk_out, pk_out) = keypair_from_seed(NET, &[8u8; 32]);
    let mut input = InputNoteWitness {
        is_dummy: false,
        amount: in_amount,
        secret_key: sk,
        salt: dg(111),
        path_bits: [false; NOTE_TREE_DEPTH],
        siblings: [StarkDigest::zero(); NOTE_TREE_DEPTH],
    };
    let cm = input.commitment(NET, ASSET);
    let idx = tree.push(cm);
    let (bits, siblings) = tree.path(idx);
    input.path_bits = bits;
    input.siblings = siblings;
    let root = tree.root().to_bytes();
    let w = TransferWitness {
        inputs: [input, InputNoteWitness::dummy(dg(303), dg(404))],
        outputs: [
            OutputNoteWitness { amount: out_amounts[0], pk_hash: pk_out, salt: dg(505) },
            OutputNoteWitness {
                amount: out_amounts[1],
                pk_hash: hash_pk(NET, &dg(606)),
                salt: dg(707),
            },
        ],
    };
    (w, root)
}

/// Signed carries (Antony approval t794s2755, 9:15 AM ET 22 Dec
/// 2026): an honest transfer that borrows across a limb must prove
/// AND verify end to end. Spending 65536 as 65535 + 1 needs carry
/// -1 at limb 0 in all three modes.
#[test]
fn borrow_across_limb_proves_and_verifies() {
    // Transfer: 65536 -> 65535 + 1.
    let (w, root) = spend_witness(65_536, [65_535, 1]);
    let (stmt, proof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Transfer,
        0,
        None,
        root,
        &w,
    )
    .expect("honest borrow transfer proves");
    println!(
        "measured stark proof size (borrow transfer): {} bytes (cap {})",
        proof.len(),
        MAX_STARK_PROOF_BYTES
    );
    assert!(proof.len() <= MAX_STARK_PROOF_BYTES, "proof {} exceeds cap", proof.len());
    verify_stark_proof(NET, &stmt, &proof).expect("honest borrow transfer verifies");

    // Shield: delta 65536 -> 65535 + 1 (two dummies in).
    let tree = NoteTree::new(NET);
    let (_sk_b, pk_b) = keypair_from_seed(NET, &[2u8; 32]);
    let w = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(dg(101), dg(202)),
            InputNoteWitness::dummy(dg(303), dg(404)),
        ],
        outputs: [
            OutputNoteWitness { amount: 65_535, pk_hash: pk_b, salt: dg(505) },
            OutputNoteWitness { amount: 1, pk_hash: hash_pk(NET, &dg(606)), salt: dg(707) },
        ],
    };
    let (stmt, proof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Shield,
        65_536,
        Some([2u8; 33]),
        tree.root().to_bytes(),
        &w,
    )
    .expect("honest borrow shield proves");
    assert!(proof.len() <= MAX_STARK_PROOF_BYTES, "proof {} exceeds cap", proof.len());
    verify_stark_proof(NET, &stmt, &proof).expect("honest borrow shield verifies");

    // Unshield: 65536 -> 65534 + 1 out, 1 unshielded. Limb 0 needs
    // 65534 + 1 + 1 = 65536 against input limb 0, so it borrows too.
    let (w, root) = spend_witness(65_536, [65_534, 1]);
    let (stmt, proof) = prove_private_transfer(
        NET,
        ASSET,
        PrivateDeltaMode::Unshield,
        1,
        Some([2u8; 33]),
        root,
        &w,
    )
    .expect("honest borrow unshield proves");
    assert!(proof.len() <= MAX_STARK_PROOF_BYTES, "proof {} exceeds cap", proof.len());
    verify_stark_proof(NET, &stmt, &proof).expect("honest borrow unshield verifies");
}

/// Adversarial counterpart: a carry outside {-2, -1, 0, 1, 2} or a
/// nonzero top carry has no satisfying trace. The AIR range
/// constraint is c(c-1)(c+1)(c-2)(c+2) == 0 over BabyBear; check it
/// is zero exactly on the signed range (negative carries are
/// p-1 / p-2) and nonzero for 3 / -3 and neighbours. No u64 amounts
/// can force |carry| = 3 through the prover (|limb diff| <=
/// 3*65535 + 2 = 196607 < 3*65536), so the prover/conservation
/// refusal is exercised with a nonzero top carry (u64 wrap mint).
#[test]
fn attack_carry_outside_signed_range_and_nonzero_top_refused() {
    let p = u64::from(BABY_BEAR_P);
    let carry_poly = |c: u64| -> u64 {
        let factors = [c, (c + p - 1) % p, (c + 1) % p, (c + p - 2) % p, (c + 2) % p];
        factors.iter().fold(1u64, |acc, &f| (acc * f) % p)
    };
    for c in [p - 2, p - 1, 0, 1, 2] {
        assert_eq!(carry_poly(c), 0, "carry {c} must be in the signed range");
    }
    for c in [3, p - 3, 4, p - 4, 65_536] {
        assert_ne!(carry_poly(c), 0, "carry {c} must be outside the signed range");
    }
    // Nonzero top carry: in = u64::MAX, shield 1 more, out = 0 only
    // "balances" with top carry 1 (mod-2^64 wrap), so it refuses.
    assert!(matches!(
        check_conservation_u64([u64::MAX, 0], [0, 0], PrivateDeltaMode::Shield, 1),
        Err(LedgerError::InvalidStarkProof)
    ));
    let (w, root) = spend_witness(u64::MAX, [0, 0]);
    assert!(
        prove_private_transfer(
            NET,
            ASSET,
            PrivateDeltaMode::Shield,
            1,
            Some([2u8; 33]),
            root,
            &w,
        )
        .is_err(),
        "nonzero-top-carry wrap mint must never produce a proof"
    );

    // B-3 (Gemini red-team, PR #757 Round 9): the same attacks as
    // RAW 128-row traces through the real prover + verifier. The
    // carry columns are the only mutated values, so only the
    // carry-ripple block of `TransferAir::eval` (the per-limb
    // equations plus the signed-range polynomial) can refuse
    // them: deleting that block makes each trace below prove and
    // verify, failing this test. (Deleting only the range
    // polynomial is still caught by the equations themselves —
    // defense in depth, since no honest u64 limbs can satisfy
    // the equations with |carry| = 3.)
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = shield_witness();
    let stmt =
        manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    // Carry outside the signed range: c_0 = 3.
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([0, 0, 60, 40]),
        [3, 0, 0],
    )
    .expect("raw c0=3 trace builds");
    assert_raw_trace_refused(&stmt, &raw);
    // Wrong but in-range carry: c_0 = 1 unbalances limb 0 by
    // 65536 while satisfying the range polynomial, so only the
    // ripple equations refuse it.
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([0, 0, 60, 40]),
        [1, 0, 0],
    )
    .expect("raw c0=1 trace builds");
    assert_raw_trace_refused(&stmt, &raw);
    // Nonzero top carry: u64::MAX in, shield 1, 0 + 0 out.
    // Limbs 0..3 ripple with carries [1, 1, 1]; limb 3 balances
    // only with a top carry of 1, which the AIR forces to 0, so
    // the forced-zero top carry is the only refusing constraint.
    let (w, root) = spend_witness(u64::MAX, [0, 0]);
    let stmt =
        manual_statement(&w, PrivateDeltaMode::Shield, 1, Some([2u8; 33]), root);
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([u64::MAX, 0, 0, 0]),
        [1, 1, 1],
    )
    .expect("raw top-carry trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-3 valued dummy, raw (Gemini red-team, PR #757 Round 9): a
/// dummy input carrying 500, spent as 300 + 200 in Transfer
/// mode. u64 conservation, note commitments, nullifiers, and
/// range checks are all honest for these amounts, and the
/// Merkle root binding is (correctly) skipped for dummies, so
/// the dummy-zero block (`dummy * limb == 0`) is the only AIR
/// constraint that can refuse it: deleting that block makes
/// this trace prove and verify, failing this test.
#[test]
fn attack_valued_dummy_raw_trace_refused() {
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (mut w, root) = shield_witness();
    w.inputs[0].amount = 500; // still is_dummy == true
    w.outputs[0].amount = 300;
    w.outputs[1].amount = 200;
    let stmt = manual_statement(&w, PrivateDeltaMode::Transfer, 0, None, root);
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([500, 0, 300, 200]),
        [0, 0, 0],
    )
    .expect("raw valued-dummy trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-3 out-of-range limb, raw (Gemini red-team, PR #757
/// Round 9): output 0's low limb set to 65536 in every row of
/// an otherwise honest shield trace. The 16-bit range-check
/// rows (limb == sum of 16 bits) and the note bindings refuse
/// it; deleting the limb range-check block is caught here in
/// combination with the bindings that read the same columns.
#[test]
fn attack_out_of_range_limb_raw_trace_refused() {
    use mastercoin_stark::air::{C_LIMBS, WIDTH};
    use mastercoin_stark::config::Val;
    use mastercoin_stark::params::TRACE_HEIGHT;
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = shield_witness();
    let stmt =
        manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    let mut raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([0, 0, 60, 40]),
        [0, 0, 0],
    )
    .expect("raw trace builds");
    // Note index 2 (output 0), limb 0: C_LIMBS + 4*2 + 0.
    for r in 0..TRACE_HEIGHT {
        raw.values[r * WIDTH + C_LIMBS + 8] = Val::new(65_536);
    }
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-2 trace-height pin (Gemini red-team, PR #757 Round 9;
/// pinned value corrected in Round 10). Plonky3 v0.8.0 stores
/// the EXTENDED degree `log2(trace height) + is_zk` in
/// `degree_bits` (p3-uni-stark `src/prover.rs`:
/// `log_ext_degree = log_degree + config.is_zk()`; `is_zk` is 1
/// because `HidingFriPcs` sets `ZK = true` in p3-fri
/// `src/hiding_pcs.rs`), so an honest 128-row proof claims
/// `degree_bits == 8 == log2(128) + 1` and a real 64-row proof
/// claims 7. Round 9 pinned 7 and CI measured honest proofs at
/// 8, rejecting every honest proof.
///
/// This distinguishes the explicit pins from the HidingFriPcs
/// hiding-budget coincidence in three ways. (1) The tampered
/// honest proofs below were produced at height 128, where the
/// hiding budget is already satisfied, and only the claimed
/// `degree_bits` field changes, so no prover-side hiding
/// budget can explain their refusal: `verify_stark_proof`
/// rejects them at its explicit pin before Plonky3 runs (the
/// pin precedes `p3_uni_stark::verify` in `verifier.rs`).
/// (2) A real 64-row proof, when the prover emits one, exists
/// as bytes carrying 7, so its refusal cannot be a prover-side
/// budget failure either. (3) Relabelling that 64-row proof to
/// the pinned 8 passes the degree pin yet still refuses,
/// because the AIR's `when_last_row` step pin makes a 64-row
/// trace algebraically unsatisfiable (last step 63 != 127)
/// regardless of any PCS parameter. Deleting both pins would
/// let the honest 64-row prefix verify, failing this test.
#[test]
fn attack_trace_height_pin_refuses_short_trace() {
    use mastercoin_stark::params::{
        EXPECTED_PROOF_DEGREE_BITS, LOG_TRACE_HEIGHT, TRACE_HEIGHT, ZK_DEGREE_BITS_OFFSET,
    };
    use mastercoin_stark::proof_inspect::{parse_degree_bits, with_degree_bits};
    use mastercoin_stark::prover::{build_raw_trace_for_test, prove_raw_trace_for_test};

    assert_eq!(ZK_DEGREE_BITS_OFFSET, 1, "HidingFriPcs sets ZK = true in Plonky3 0.8.0");
    assert_eq!(EXPECTED_PROOF_DEGREE_BITS, LOG_TRACE_HEIGHT + ZK_DEGREE_BITS_OFFSET);
    assert_eq!(
        1usize << (EXPECTED_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET),
        TRACE_HEIGHT,
        "extended degree minus the ZK offset is the base trace height"
    );
    let (stmt, proof, _) = shield_proof();
    let honest_bits = parse_degree_bits(&proof).expect("honest proof parses");
    println!("honest proof degree_bits: {honest_bits} (expect {EXPECTED_PROOF_DEGREE_BITS})");
    assert_eq!(
        honest_bits, EXPECTED_PROOF_DEGREE_BITS,
        "Plonky3 degree_bits for a 128-row trace under HidingFriPcs must be log2(128) + is_zk == 8"
    );
    verify_stark_proof(NET, &stmt, &proof).expect("honest proof still verifies");

    // Same honest transcript, lying about its height. 7 is the
    // value a real 64-row proof carries and 9 would claim a
    // 256-row base trace; both must hit the explicit pin.
    for bits in [EXPECTED_PROOF_DEGREE_BITS - 1, EXPECTED_PROOF_DEGREE_BITS + 1] {
        let forged = with_degree_bits(&proof, bits).expect("re-serialize");
        assert_eq!(parse_degree_bits(&forged), Some(bits));
        assert_eq!(
            verify_stark_proof(NET, &stmt, &forged),
            Err(LedgerError::InvalidStarkProof),
            "proof claiming degree_bits={bits} must be refused by the height pin"
        );
    }

    // A real truncated trace: the first 64 rows of the honest
    // shield trace, proved at height 64. Rows 64..68 (output
    // limb range checks) never execute in such a trace, which
    // is exactly the forgery surface B-2 names.
    let (w, root) = shield_witness();
    let stmt64 =
        manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt64,
        &w,
        limbs_of([0, 0, 60, 40]),
        [0, 0, 0],
    )
    .expect("raw trace builds");
    match prove_raw_trace_for_test(&raw.values, 64, &raw.public_inputs) {
        Ok(bytes) => {
            assert_eq!(
                parse_degree_bits(&bytes),
                Some(EXPECTED_PROOF_DEGREE_BITS - 1),
                "a 64-row proof must claim degree_bits == log2(64) + is_zk == 7"
            );
            assert_eq!(
                verify_stark_proof(NET, &stmt64, &bytes),
                Err(LedgerError::InvalidStarkProof),
                "64-row proof must be refused by the height pin"
            );
            // Relabelling the short proof to the pinned value
            // passes the degree pin but must still refuse: the
            // AIR step pin (last step 63 != 127) and Plonky3's
            // domain reconstruction reject it, so the degree
            // pin is not the only line of defence.
            let relabelled =
                with_degree_bits(&bytes, EXPECTED_PROOF_DEGREE_BITS).expect("re-serialize");
            assert_eq!(parse_degree_bits(&relabelled), Some(EXPECTED_PROOF_DEGREE_BITS));
            assert_eq!(
                verify_stark_proof(NET, &stmt64, &relabelled),
                Err(LedgerError::InvalidStarkProof),
                "64-row proof relabelled to degree_bits=8 must still be refused"
            );
        }
        Err(_) => {
            // The prover itself refused the truncated trace;
            // either way no 64-row proof verifies. The tamper
            // cases above still cover the explicit pin without
            // relying on this prover-side refusal.
        }
    }
}

/// B-3 real-verifier coverage (Gemini red-team, PR #757
/// Round 9): statement substitutions, the Mainnet gate, and
/// the proof-size cap, all through `verify_stark_proof` on a
/// real honest proof.
#[test]
fn attack_verifier_statement_substitutions_refused() {
    let (stmt, proof, _) = shield_proof();
    // Cross-asset mix: the notes were committed under ASSET.
    let mut forged = stmt.clone();
    forged.asset = ASSET + 1;
    assert_eq!(
        verify_stark_proof(NET, &forged, &proof),
        Err(LedgerError::InvalidStarkProof),
        "cross-asset statement must be refused"
    );
    // Bound-account substitution (relay hijack of the shield).
    let mut forged = stmt.clone();
    forged.bound_account = Some([3u8; 33]);
    assert_eq!(
        verify_stark_proof(NET, &forged, &proof),
        Err(LedgerError::InvalidStarkProof),
        "bound-account substitution must be refused"
    );
    // Mainnet is gated off before any proof work.
    assert_eq!(
        verify_stark_proof(LedgerNetwork::Mainnet, &stmt, &proof),
        Err(LedgerError::InvalidStarkProof),
        "Mainnet must refuse private-transfer proofs"
    );
    // One byte over the 256 KiB cap: ProofTooLarge, exactly.
    let oversized = vec![0u8; MAX_STARK_PROOF_BYTES + 1];
    assert_eq!(oversized.len(), 262_145);
    assert_eq!(
        verify_stark_proof(NET, &stmt, &oversized),
        Err(LedgerError::ProofTooLarge),
        "262145-byte proof must hit the cap"
    );
}
