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
    assert!(proof.len() <= MAX_STARK_PROOF_BYTES, "proof {} exceeds cap", proof.len());
    verify_stark_proof(NET, &stmt, &proof).expect("valid proof verifies");
}

/// T1-C1: witness material must not be recoverable from the proof
/// transcript — hiding PCS means two proofs of the SAME witness
/// differ, and no raw witness lane bytes appear in the proof.
#[test]
fn attack_t1c1_witness_not_recoverable_from_proof() {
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
    for input in w.inputs.iter() {
        for bytes in [input.secret_key.to_bytes(), input.salt.to_bytes()] {
            assert!(
                !p1.windows(32).any(|win| win == bytes),
                "witness digest bytes leak into proof transcript"
            );
        }
    }
    // No deterministic padding: proof is not a simple repeating fill.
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
