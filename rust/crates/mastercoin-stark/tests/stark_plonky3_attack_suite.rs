//! Slice P1 attack regressions against the Plonky3 engine
//! (fix-is-a-claim: the attacks that failed the hand-rolled
//! prover must pass here). T1-C1 witness recovery, T1-C2
//! grinding/soundness, and a conservation forgery attempt.

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, MAX_STARK_PROOF_BYTES,
};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::params::{
    EXTENSION_DEGREE, FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, HIDING_REQUIRED,
};
use mastercoin_stark::poseidon2::{hash_note, hash_pk};
use mastercoin_stark::{
    keypair_from_seed, prove_private_transfer, verify_stark_proof, InputNoteWitness, NoteTree,
    OutputNoteWitness, TransferWitness,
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
}
