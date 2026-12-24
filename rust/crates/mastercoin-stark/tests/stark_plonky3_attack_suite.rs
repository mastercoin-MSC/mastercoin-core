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

/// A raw malicious trace counts as refused only through an
/// identified mechanism (B-4, PR #757): either the prover
/// emits bytes and the real verifier rejects them (the
/// release-profile path), or Plonky3's debug constraint check
/// panics while proving (the debug-profile path, accepted
/// only when the panic payload identifies itself as that
/// check). A prover error or an unrelated panic fails the
/// test: earlier revisions folded both into a silent pass, so
/// any bug in the test harness itself looked like a refusal.
/// No mock verifier and no local stand-in for the AIR here.
fn assert_raw_trace_refused(
    stmt: &mastercoin_ledger_core::PrivateTransferStatement,
    raw: &mastercoin_stark::prover::RawTraceForTest,
) {
    use mastercoin_stark::params::TRACE_HEIGHT;
    use mastercoin_stark::prover::{
        is_constraint_check_panic, prove_raw_trace_for_test, RawProveOutcome,
    };
    match prove_raw_trace_for_test(&raw.values, TRACE_HEIGHT, &raw.public_inputs) {
        RawProveOutcome::Proved(bytes) => assert_eq!(
            verify_stark_proof(NET, stmt, &bytes),
            Err(LedgerError::InvalidStarkProof),
            "malicious raw trace produced a verifying proof"
        ),
        RawProveOutcome::Panicked(message) => assert!(
            is_constraint_check_panic(&message),
            "raw-trace prover panicked for a non-constraint reason \
             (not an AIR refusal): {message}"
        ),
        RawProveOutcome::Refused(e) => panic!(
            "raw-trace prover returned {e:?} instead of proving or \
             tripping the constraint check; cannot attribute the refusal"
        ),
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

/// B-4 out-of-range limb, raw, non-vacuous (Gemini red-team,
/// PR #757). The Round-9 version only overwrote one limb
/// column with 65536, so the note bindings and conservation
/// refused it even with the range-check block deleted. This
/// version builds the full forgery the range checks exist to
/// stop: output 0 carries LSB-first limbs
/// `[65536 + 60, p - 1, 0, 0]` with carry `c_0 = p - 1`
/// (i.e. `-1`). Field conservation for the shield of 100
/// then holds exactly — limb 0: `100 == 65596 + 40 -
/// 65536`, limb 1: `-1 == (p - 1) (mod p)` with `c_1 = 0` —
/// the signed-carry polynomial accepts `p - 1`, and the
/// statement's output commitment is `H_note` computed over
/// these very lanes (`hash_note_from_limbs`), so the note
/// bindings hold too. The 16-bit range-check rows
/// (`air.rs`, limb == sum of 16 bits) are the ONLY
/// constraints that can refuse this trace: deleting that
/// block makes the trace prove and verify — output 0 would
/// carry `65596 - 65536 = 60` at limb 0 while its limb-1
/// field lane `p - 1` impersonates `-1 * 65536` of value
/// out of thin air — and this test fails.
#[test]
fn attack_out_of_range_limb_raw_trace_refused() {
    use mastercoin_stark::poseidon2::hash_note_from_limbs;
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = shield_witness();
    let p_minus_1 = BABY_BEAR_P - 1;
    // Statement whose output-0 commitment matches the forged
    // lanes (big-endian here), output 1 and nullifiers honest.
    let mut stmt =
        manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    stmt.new_commitments[0] = hash_note_from_limbs(
        NET,
        ASSET,
        [0, 0, p_minus_1, 65_536 + 60],
        &w.outputs[0].pk_hash,
        &w.outputs[0].salt,
    )
    .to_bytes();
    let mut limbs = limbs_of([0, 0, 60, 40]);
    limbs[2] = [65_536 + 60, p_minus_1, 0, 0];
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs,
        [p_minus_1, 0, 0],
    )
    .expect("raw out-of-range-limb trace builds");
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
/// (2) A real 256-row proof (height 256 >= 78, past the hiding
/// budget `2 * (34 + 5 * 1) == 78`) exists as bytes carrying 9,
/// so its refusal cannot be a prover-side budget failure
/// either. (3) Relabelling that 256-row proof to the pinned 8
/// passes the degree pin yet still refuses, because the AIR's
/// `when_last_row` step pin makes a 256-row trace algebraically
/// unsatisfiable regardless of any PCS parameter. Deleting
/// both pins would let the doubled trace verify, failing this
/// test. The 64-row prefix is kept only for the debug-profile
/// constraint-panic path: with `debug_assertions` off,
/// `HidingFriPcs::commit` hits `HidingBudgetExceeded`
/// (mask_height 64 < 78) which `prove_trace_values` maps to
/// `InvalidStarkProof`, so a `Proved` 64-row proof is
/// unreachable in release builds (Gemini red-team B-1).
#[test]
fn attack_trace_height_pin_refuses_short_trace() {
    use mastercoin_stark::params::{
        EXPECTED_PROOF_DEGREE_BITS, LOG_TRACE_HEIGHT, TRACE_HEIGHT, ZK_DEGREE_BITS_OFFSET,
    };
    use mastercoin_stark::proof_inspect::{parse_degree_bits, with_degree_bits};
    use mastercoin_stark::prover::{
        build_raw_trace_for_test, is_constraint_check_panic, prove_raw_trace_for_test,
        RawProveOutcome,
    };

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

    // A real 64-row prefix: the first 64 rows of the honest
    // shield trace, proved at height 64. Rows 64..68 (output
    // limb range checks) never execute in such a trace, which
    // is exactly the forgery surface B-2 names. Height 64 is
    // below the hiding budget `2 * (34 + 5 * 1) == 78`, so in
    // release builds (`debug_assertions` off) `HidingFriPcs`
    // returns `HidingBudgetExceeded`, which `prove_trace_values`
    // maps to `InvalidStarkProof`: a `Proved` 64-row proof is
    // unreachable there (B-1). The `Refused(InvalidStarkProof)`
    // arm is therefore the expected release outcome and is
    // named explicitly below, not a bare panic. In debug builds
    // Plonky3 runs `check_constraints` before `pcs.commit`, so
    // the truncated trace panics on the AIR step pin instead.
    // In either profile a `Proved` outcome still gets the full
    // degree + relabel checks, and the tamper cases above cover
    // the explicit verifier pin regardless.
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
        RawProveOutcome::Proved(bytes) => {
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
        RawProveOutcome::Panicked(message) => {
            // Debug profile: the truncated trace trips
            // Plonky3's constraint check (the AIR step pin makes
            // its last row unsatisfiable). Accept only an
            // identified constraint-check panic (B-4); an
            // unrelated panic must fail here, not pass silently.
            // The tamper cases above cover the explicit
            // verifier pin either way.
            assert!(
                cfg!(debug_assertions),
                "64-row prover panicked in a release build; check_constraints \
                 is disabled there, so a panic is not an AIR refusal: {message}"
            );
            assert!(
                is_constraint_check_panic(&message),
                "64-row prover panicked for a non-constraint reason: {message}"
            );
        }
        RawProveOutcome::Refused(e) => {
            // Release profile: `HidingFriPcs::commit` rejects
            // mask_height 64 < 78 with `HidingBudgetExceeded`,
            // which `prove_trace_values` maps to
            // `InvalidStarkProof`. Accept exactly that variant
            // with `debug_assertions` off; in a debug build the
            // constraint check runs before `pcs.commit`, so a
            // `Refused` here would mask a harness bug.
            assert!(
                !cfg!(debug_assertions),
                "64-row prover returned {e:?} in a debug build; expected the \
                 constraint-check panic, not a hiding-budget refusal"
            );
            assert_eq!(
                e,
                LedgerError::InvalidStarkProof,
                "64-row release refusal must be the mapped \
                 HidingBudgetExceeded error"
            );
        }
    }

    // A real 256-row proof: height 256 clears the hiding budget
    // (256 >= 78), so release builds emit genuine
    // `degree_bits == 9` bytes covering the whole 128-row trace
    // doubled. `verify_stark_proof` must refuse them at the
    // explicit degree pin, and relabelling to the pinned 8 must
    // still refuse via the AIR step pin (the step 127 -> 0 wrap
    // between the doubled halves is unsatisfiable) plus domain
    // reconstruction. In debug builds the same trace trips the
    // constraint check instead (B-4), so both profiles converge
    // on refusal without dead branches.
    let mut values256 = raw.values.clone();
    values256.extend_from_slice(&raw.values);
    match prove_raw_trace_for_test(&values256, 256, &raw.public_inputs) {
        RawProveOutcome::Proved(bytes) => {
            assert_eq!(
                parse_degree_bits(&bytes),
                Some(EXPECTED_PROOF_DEGREE_BITS + 1),
                "a 256-row proof must claim degree_bits == log2(256) + is_zk == 9"
            );
            assert_eq!(
                verify_stark_proof(NET, &stmt64, &bytes),
                Err(LedgerError::InvalidStarkProof),
                "256-row proof must be refused by the height pin"
            );
            let relabelled =
                with_degree_bits(&bytes, EXPECTED_PROOF_DEGREE_BITS).expect("re-serialize");
            assert_eq!(parse_degree_bits(&relabelled), Some(EXPECTED_PROOF_DEGREE_BITS));
            assert_eq!(
                verify_stark_proof(NET, &stmt64, &relabelled),
                Err(LedgerError::InvalidStarkProof),
                "256-row proof relabelled to degree_bits=8 must still be refused"
            );
        }
        RawProveOutcome::Panicked(message) => {
            assert!(
                cfg!(debug_assertions),
                "256-row prover panicked in a release build; check_constraints \
                 is disabled there, so a panic is not an AIR refusal: {message}"
            );
            assert!(
                is_constraint_check_panic(&message),
                "256-row prover panicked for a non-constraint reason: {message}"
            );
        }
        RawProveOutcome::Refused(e) => panic!(
            "256-row prover returned {e:?}; height 256 clears the hiding \
             budget, so a refusal cannot be attributed to the height pins"
        ),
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

/// B-3 statement shape, exact errors (Gemini red-team, PR
/// #757): the standalone verifier must refuse §2.1-invalid
/// statements itself, with the ledger's frozen variants, not
/// lean on `LedgerState` having checked first. Each case
/// mutates one field of an honest shield statement; before
/// the fix every case fell through to Plonky3 and surfaced
/// as `InvalidStarkProof` (and a proof honestly generated
/// *for* the mutated statement verified — see the forged
/// proof test below), so these exact-variant assertions fail
/// if `validate_statement_shape` is removed from
/// `verify_stark_proof`.
#[test]
fn attack_statement_shape_invariants_exact_errors() {
    use mastercoin_ledger_core::PrivateProofVerifier as _;
    let (stmt, proof, _) = shield_proof();
    let cases: Vec<(
        &str,
        mastercoin_ledger_core::PrivateTransferStatement,
        LedgerError,
    )> = {
        let mut v = Vec::new();
        let mut s = stmt.clone();
        s.mode = PrivateDeltaMode::Transfer; // keeps delta 100 + bound account
        v.push(("transfer with delta and bound account", s, LedgerError::InvalidPrivateStatement));
        let mut s = stmt.clone();
        s.bound_account = None;
        v.push(("shield without bound account", s, LedgerError::InvalidPrivateStatement));
        let mut s = stmt.clone();
        s.mode = PrivateDeltaMode::Unshield;
        s.bound_account = None;
        v.push(("unshield without bound account", s, LedgerError::InvalidPrivateStatement));
        let mut s = stmt.clone();
        s.delta_amount = 0;
        v.push(("shield with zero delta", s, LedgerError::ZeroAmount));
        let mut s = stmt.clone();
        s.nullifiers[1] = s.nullifiers[0];
        v.push(("duplicate nullifier in tx", s, LedgerError::DuplicateNullifierInTx));
        let mut s = stmt.clone();
        s.new_commitments[0] = [0u8; 32];
        v.push(("empty-leaf output commitment", s, LedgerError::InvalidNoteCommitment));
        let mut s = stmt.clone();
        s.new_commitments[1] = s.new_commitments[0];
        v.push(("duplicate output commitment", s, LedgerError::DuplicateNoteCommitment));
        v
    };
    for (name, forged, expected) in cases {
        assert_eq!(
            verify_stark_proof(NET, &forged, &proof),
            Err(expected.clone()),
            "{name} must be refused by the standalone verifier"
        );
        // The trait object wired into `LedgerState` is the same
        // code path and owes callers the same refusal.
        assert_eq!(
            mastercoin_stark::Plonky3PrivateVerifier.verify_private_transfer(
                NET, &forged, &proof
            ),
            Err(expected),
            "{name} must be refused via Plonky3PrivateVerifier"
        );
    }
    // And the untouched statement still verifies (liveness).
    verify_stark_proof(NET, &stmt, &proof).expect("honest statement still verifies");
}

/// Prove a raw trace that is expected to be AIR-satisfiable,
/// returning its bytes. Anything else is a test failure: the
/// forged-statement cases below only mean something if a real
/// proof for the invalid statement actually exists.
fn prove_raw_expect_bytes(
    raw: &mastercoin_stark::prover::RawTraceForTest,
    what: &str,
) -> Vec<u8> {
    use mastercoin_stark::params::TRACE_HEIGHT;
    use mastercoin_stark::prover::{prove_raw_trace_for_test, RawProveOutcome};
    match prove_raw_trace_for_test(&raw.values, TRACE_HEIGHT, &raw.public_inputs) {
        RawProveOutcome::Proved(bytes) => bytes,
        RawProveOutcome::Panicked(m) => {
            panic!("{what}: expected an AIR-satisfiable trace, prover panicked: {m}")
        }
        RawProveOutcome::Refused(e) => {
            panic!("{what}: expected an AIR-satisfiable trace, prover refused: {e:?}")
        }
    }
}

/// B-3 forged proofs (Gemini red-team, PR #757): raw-prove
/// statements that violate §2.1 in ways the AIR cannot see
/// (duplicate nullifiers/commitments are equalities *between*
/// public inputs; a missing bound account is all-zero limbs).
/// The traces are AIR-satisfiable, so real proofs exist; the
/// standalone verifier must still refuse them with the exact
/// shape errors. Before the fix, `verify_stark_proof`
/// returned `Ok(())` for every one of these bytes.
#[test]
fn attack_forged_proofs_for_invalid_statements_refused() {
    use mastercoin_stark::prover::build_raw_trace_for_test;

    // Same-tx double spend: both inputs are the same dummy, so
    // nf_0 == nf_1 while every AIR constraint holds.
    let (mut w, root) = shield_witness();
    w.inputs[1] = w.inputs[0].clone();
    let stmt = manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    assert_eq!(stmt.nullifiers[0], stmt.nullifiers[1], "forgery setup");
    let raw = build_raw_trace_for_test(NET, ASSET, &stmt, &w, limbs_of([0, 0, 60, 40]), [0, 0, 0])
        .expect("raw dup-nullifier trace builds");
    let bytes = prove_raw_expect_bytes(&raw, "duplicate nullifier");
    assert_eq!(
        verify_stark_proof(NET, &stmt, &bytes),
        Err(LedgerError::DuplicateNullifierInTx)
    );

    // Duplicate output commitment: both outputs identical.
    let (mut w, root) = shield_witness();
    w.outputs[0].amount = 50;
    w.outputs[1] = w.outputs[0].clone();
    let stmt = manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    assert_eq!(stmt.new_commitments[0], stmt.new_commitments[1], "forgery setup");
    let raw = build_raw_trace_for_test(NET, ASSET, &stmt, &w, limbs_of([0, 0, 50, 50]), [0, 0, 0])
        .expect("raw dup-commitment trace builds");
    let bytes = prove_raw_expect_bytes(&raw, "duplicate commitment");
    assert_eq!(
        verify_stark_proof(NET, &stmt, &bytes),
        Err(LedgerError::DuplicateNoteCommitment)
    );

    // Shield with no bound account: account-binding limbs are
    // all zero, which the AIR's conservation never reads.
    let (w, root) = shield_witness();
    let stmt = manual_statement(&w, PrivateDeltaMode::Shield, 100, None, root);
    let raw = build_raw_trace_for_test(NET, ASSET, &stmt, &w, limbs_of([0, 0, 60, 40]), [0, 0, 0])
        .expect("raw unbound-shield trace builds");
    let bytes = prove_raw_expect_bytes(&raw, "shield without bound account");
    assert_eq!(
        verify_stark_proof(NET, &stmt, &bytes),
        Err(LedgerError::InvalidPrivateStatement)
    );

    // Transfer carrying a delta and a bound account (Gemini's
    // example values). Two lines now refuse it: the AIR pins
    // Transfer delta/account limbs to zero (debug profile:
    // constraint-check panic while proving), and the
    // verifier's shape check refuses any emitted proof
    // (release profile) before Plonky3 runs.
    use mastercoin_stark::prover::{
        is_constraint_check_panic, prove_raw_trace_for_test, RawProveOutcome,
    };
    let (w, root) = spend_witness(100, [60, 40]);
    let stmt = manual_statement(
        &w,
        PrivateDeltaMode::Transfer,
        999_999,
        Some([0xAA; 33]),
        root,
    );
    let raw = build_raw_trace_for_test(NET, ASSET, &stmt, &w, limbs_of([100, 0, 60, 40]), [0, 0, 0])
        .expect("raw transfer-with-delta trace builds");
    match prove_raw_trace_for_test(
        &raw.values,
        mastercoin_stark::params::TRACE_HEIGHT,
        &raw.public_inputs,
    ) {
        RawProveOutcome::Proved(bytes) => assert_eq!(
            verify_stark_proof(NET, &stmt, &bytes),
            Err(LedgerError::InvalidPrivateStatement),
            "transfer with delta/bound account must refuse at the verifier"
        ),
        RawProveOutcome::Panicked(message) => assert!(
            is_constraint_check_panic(&message),
            "transfer-with-delta prover panicked off-constraint: {message}"
        ),
        RawProveOutcome::Refused(e) => panic!("transfer-with-delta prover returned {e:?}"),
    }
    // Regardless of proving, the verifier owes the exact shape
    // error for this statement on any proof bytes at all.
    let (_honest_stmt, honest_proof, _) = shield_proof();
    assert_eq!(
        verify_stark_proof(NET, &stmt, &honest_proof),
        Err(LedgerError::InvalidPrivateStatement)
    );
}

/// B-QA-1 case 1 (Muse QA, PR #757): a non-member spend through
/// the real verifier. One lane of sibling 0 of the real input is
/// flipped in the trace witness, while the statement root stays
/// the genuine tree root and everything else is honest, so the
/// fold does not reach the public root. Only the level-19 Merkle
/// binding (`air.rs`, `out(j) == p(29+j)` skipped for dummies)
/// plus the `C_CUR` chaining can refuse it: deleting that
/// binding makes this trace prove and verify, failing this test.
/// `statement_for_witness` refuses this witness natively, but a
/// raw prover bypasses it, so only a raw trace is evidence.
#[test]
fn attack_nonmember_spend_raw_trace_refused() {
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = spend_witness(100, [60, 40]);
    let stmt = manual_statement(&w, PrivateDeltaMode::Transfer, 0, None, root);
    // Sanity: the honest witness folds to the statement root,
    // so the flipped lane is the only forged material.
    let mut w_bad = w.clone();
    let mut lane = w_bad.inputs[0].siblings[0].0[0];
    lane = if lane == 0 { 1 } else { 0 };
    assert!(lane < BABY_BEAR_P);
    w_bad.inputs[0].siblings[0].0[0] = lane;
    assert_ne!(
        w_bad.inputs[0].siblings[0], w.inputs[0].siblings[0],
        "forgery setup: sibling must differ"
    );
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w_bad,
        limbs_of([100, 0, 60, 40]),
        [0, 0, 0],
    )
    .expect("raw non-member trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-QA-1 case 2 (Muse QA, PR #757): forged nullifier through
/// the real verifier. The witness is honest; only
/// `statement.nullifiers[0]` is replaced by an unrelated canonical
/// digest, so the nullifier permutation output cannot equal the
/// public nullifier. Only the nullifier binding (`air.rs`,
/// `out(j) == p(37+j)`) can refuse it: deleting that binding
/// makes this trace prove and verify, failing this test. The
/// fresh digest also stands in for a repeated spend of one real
/// note (the ledger spent set would never see the true nullifier
/// twice).
#[test]
fn attack_forged_nullifier_raw_trace_refused() {
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = spend_witness(100, [60, 40]);
    let mut stmt = manual_statement(&w, PrivateDeltaMode::Transfer, 0, None, root);
    let forged = dg(424242).to_bytes();
    assert_ne!(forged, stmt.nullifiers[0], "forgery setup: must differ");
    assert_ne!(forged, stmt.nullifiers[1], "forgery setup: no duplicate");
    stmt.nullifiers[0] = forged;
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([100, 0, 60, 40]),
        [0, 0, 0],
    )
    .expect("raw forged-nullifier trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-QA-1 case 3 (Muse QA, PR #757): mismatched output
/// commitment through the real verifier. The trace limbs stay
/// honest for 60 + 40 against a shield of 100, but
/// `statement.new_commitments[0]` is `H_note` of a larger amount
/// (same pk/salt), so the published commitment encodes more
/// value than the conservation block balanced. Only the
/// output-commitment binding (`air.rs`, `out(j) == p(53+j)`)
/// can refuse it: deleting that binding makes this trace prove
/// and verify, failing this test.
#[test]
fn attack_mismatched_output_commitment_raw_trace_refused() {
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = shield_witness();
    let mut stmt =
        manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    let inflated = hash_note(NET, ASSET, 160, &w.outputs[0].pk_hash, &w.outputs[0].salt)
        .to_bytes();
    assert_ne!(inflated, stmt.new_commitments[0], "forgery setup: must differ");
    assert_ne!(inflated, stmt.new_commitments[1], "forgery setup: no duplicate");
    stmt.new_commitments[0] = inflated;
    let raw = build_raw_trace_for_test(
        NET,
        ASSET,
        &stmt,
        &w,
        limbs_of([0, 0, 60, 40]),
        [0, 0, 0],
    )
    .expect("raw mismatched-commitment trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-QA-1 case 4 (Muse QA, PR #757): raw cross-asset notes
/// through the real verifier (spec attack matrix #4, `cm_in`
/// mismatch). A real 100 note is committed under `ASSET + 1`
/// (same keys/salts/amounts, inserted in a tree under that
/// asset, with nullifiers/commitments/root all derived under
/// `ASSET + 1`), the trace is built under `ASSET + 1`, but the
/// statement declares `ASSET`. Every non-asset public still
/// matches the trace honestly, so only the note-permutation
/// rate-lane bindings (`air.rs`, `inp(0)-p(5)`, `inp(1)-p(6)`
/// on the input and output note rows) can refuse it: deleting
/// them makes this trace prove and verify, failing this test.
#[test]
fn attack_cross_asset_notes_raw_trace_refused() {
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let asset_plus = ASSET + 1;
    let (sk, _pk) = keypair_from_seed(NET, &[7u8; 32]);
    let (_sk_out, pk_out) = keypair_from_seed(NET, &[8u8; 32]);
    let mut tree = NoteTree::new(NET);
    let mut input = InputNoteWitness {
        is_dummy: false,
        amount: 100,
        secret_key: sk,
        salt: dg(111),
        path_bits: [false; NOTE_TREE_DEPTH],
        siblings: [StarkDigest::zero(); NOTE_TREE_DEPTH],
    };
    let cm_plus = input.commitment(NET, asset_plus);
    let idx = tree.push(cm_plus);
    let (bits, siblings) = tree.path(idx);
    input.path_bits = bits;
    input.siblings = siblings;
    let root_plus = tree.root().to_bytes();
    let w = TransferWitness {
        inputs: [input, InputNoteWitness::dummy(dg(303), dg(404))],
        outputs: [
            OutputNoteWitness { amount: 60, pk_hash: pk_out, salt: dg(505) },
            OutputNoteWitness {
                amount: 40,
                pk_hash: hash_pk(NET, &dg(606)),
                salt: dg(707),
            },
        ],
    };
    let stmt_plus = mastercoin_ledger_core::PrivateTransferStatement {
        asset: asset_plus,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: root_plus,
        nullifiers: [
            w.inputs[0].nullifier(NET, asset_plus).to_bytes(),
            w.inputs[1].nullifier(NET, asset_plus).to_bytes(),
        ],
        new_commitments: [
            w.outputs[0].commitment(NET, asset_plus).to_bytes(),
            w.outputs[1].commitment(NET, asset_plus).to_bytes(),
        ],
    };
    let mut stmt = stmt_plus.clone();
    stmt.asset = ASSET; // declare the wrong asset; everything else honest
    assert_ne!(stmt.asset, stmt_plus.asset, "forgery setup");
    let raw = build_raw_trace_for_test(
        NET,
        asset_plus,
        &stmt,
        &w,
        limbs_of([100, 0, 60, 40]),
        [0, 0, 0],
    )
    .expect("raw cross-asset trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

/// B-QA-1 case 5 (Muse QA, PR #757): the carry-range polynomial
/// in isolation through the real verifier. Output 0 carries
/// LSB-first limbs `[101, 30720, 0, 0]` (all `< 65536`, so the
/// 16-bit range checks pass) and the carries are `[30720, 0, 0]`.
/// With a shield of 100 and output 1 empty, the ripple
/// equations hold exactly in the field:
/// `101 + 30720 * 65536 == 101 + (p - 1) == 100 (mod p)`
/// at limb 0 and `30720` flows through limb 1, while both
/// statement commitments are `H_note` over these very lanes,
/// so the note bindings, limb equations, and range checks all
/// hold. Only the signed-carry polynomial
/// `c(c-1)(c+1)(c-2)(c+2) == 0` can refuse it (`30720` is
/// outside `{-2, -1, 0, 1, 2}`): deleting that polynomial makes
/// this trace prove and verify, failing this test.
#[test]
fn attack_carry_range_polynomial_raw_trace_refused() {
    use mastercoin_stark::poseidon2::hash_note_from_limbs;
    use mastercoin_stark::prover::build_raw_trace_for_test;
    let (w, root) = shield_witness();
    let mut stmt =
        manual_statement(&w, PrivateDeltaMode::Shield, 100, Some([2u8; 33]), root);
    stmt.new_commitments[0] = hash_note_from_limbs(
        NET,
        ASSET,
        [0, 0, 30720, 101],
        &w.outputs[0].pk_hash,
        &w.outputs[0].salt,
    )
    .to_bytes();
    stmt.new_commitments[1] = hash_note_from_limbs(
        NET,
        ASSET,
        [0, 0, 0, 0],
        &w.outputs[1].pk_hash,
        &w.outputs[1].salt,
    )
    .to_bytes();
    let mut limbs = limbs_of([0, 0, 0, 0]);
    limbs[2] = [101, 30720, 0, 0];
    limbs[3] = [0, 0, 0, 0];
    let raw = build_raw_trace_for_test(NET, ASSET, &stmt, &w, limbs, [30720, 0, 0])
        .expect("raw carry-range trace builds");
    assert_raw_trace_refused(&stmt, &raw);
}

#[test]
fn attack_witness_debug_redacts_secrets() {
    let sentinel_sk = StarkDigest([
        111_222_333, 444_555_666, 777_888_999, 123_456_789,
        987_654_321, 135_792_468, 246_813_579, 314_159_265,
    ]);
    let sentinel_salt_in = StarkDigest([
        271_828_182, 818_284_590, 452_353_602, 874_713_526,
        624_977_572, 470_936_999, 595_749_669, 676_277_240,
    ]);
    let sentinel_salt_out = StarkDigest([
        161_803_398, 874_989_484, 820_458_683, 436_563_811,
        772_030_917, 980_576_286, 213_544_862, 270_526_046,
    ]);
    let witness = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(sentinel_sk, sentinel_salt_in),
            InputNoteWitness::dummy(dg(10), dg(11)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 42,
                pk_hash: dg(20),
                salt: sentinel_salt_out,
            },
            OutputNoteWitness {
                amount: 0,
                pk_hash: dg(21),
                salt: dg(22),
            },
        ],
    };
    let rendered = format!("{witness:?}");
    assert!(rendered.contains("[redacted]"), "Debug must redact secrets: {rendered}");
    for word in sentinel_sk
        .0
        .iter()
        .chain(sentinel_salt_in.0.iter())
        .chain(sentinel_salt_out.0.iter())
    {
        assert!(
            !rendered.contains(&word.to_string()),
            "secret word {word} leaked into Debug output: {rendered}"
        );
    }
}

#[test]
fn attack_malformed_proof_bytes_never_panic_verifier() {
    let (stmt, valid_proof, _) = shield_proof();
    // 1. Empty & oversized proofs fail closed without panicking.
    assert_eq!(
        verify_stark_proof(NET, &stmt, &[]),
        Err(LedgerError::InvalidStarkProof)
    );
    let oversized = vec![0u8; MAX_STARK_PROOF_BYTES + 1];
    assert_eq!(
        verify_stark_proof(NET, &stmt, &oversized),
        Err(LedgerError::ProofTooLarge)
    );

    // 2. Trailing byte appended to a valid proof must refuse.
    let mut with_trailing = valid_proof.clone();
    with_trailing.push(0x00);
    assert_eq!(
        verify_stark_proof(NET, &stmt, &with_trailing),
        Err(LedgerError::InvalidStarkProof)
    );

    // 3. Truncations at structural boundaries must never panic.
    for cut in [1usize, 4, 8, 16, 32, 64, 128, 512, valid_proof.len() / 2, valid_proof.len() - 1] {
        assert_eq!(
            verify_stark_proof(NET, &stmt, &valid_proof[..cut]),
            Err(LedgerError::InvalidStarkProof),
            "truncated proof at {cut} must fail closed"
        );
    }

    // 4. Strided byte mutations across the entire serialized proof must fail closed without panic.
    let step = (valid_proof.len() / 32).max(1);
    for idx in (0..valid_proof.len()).step_by(step) {
        let mut mutated = valid_proof.clone();
        mutated[idx] ^= 0xFF;
        assert_eq!(
            verify_stark_proof(NET, &stmt, &mutated),
            Err(LedgerError::InvalidStarkProof),
            "mutated proof at byte {idx} must fail closed"
        );
    }

    // 5. Deterministic pseudo-random garbage blobs must fail closed without panic.
    let mut state: u64 = 0x5EED_CAFE_BABE_1234;
    for len in [8usize, 64, 256, 2048] {
        let mut blob = vec![0u8; len];
        for b in blob.iter_mut() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (state >> 56) as u8;
        }
        assert_eq!(
            verify_stark_proof(NET, &stmt, &blob),
            Err(LedgerError::InvalidStarkProof),
            "random blob of len {len} must fail closed"
        );
    }
}

