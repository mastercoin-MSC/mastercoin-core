//! End-to-end low-difficulty prototype test (issue #65, sub-job 2).
//!
//! SECURITY PARAMETERS: this test runs at `PuzzleParams::prototype_test()`
//! (N=16, h=3, L=2^248), which is grind-trivial by design so the suite
//! finishes in seconds. The *production* profiles of this design are
//! 80-96 bits of in-flight forgery resistance (~150-bit at rest): see the
//! crate header. Config A QSB remains Mastercoin's high-assurance
//! treasury line and is untouched by anything here.
//!
//! The flow exercised is the whole pure-hash path against public APIs
//! only: keygen -> schedule-v0 witness script -> BIP 141 P2SH-P2WSH
//! wrapper -> Class C template -> locktime/sequence grind -> burn-first
//! prove -> verifier mirror + script execution -> finalized transaction
//! shape. Nothing is broadcast; all values are regtest/test fixtures.

use mastercoin_pqsb::distance::chained_pairs;
use mastercoin_pqsb::grinder::stamp_nonce;
use mastercoin_pqsb::nonce::GrindNonce;
use mastercoin_pqsb::script::{count_ops, MAX_OPS_PER_SCRIPT, MAX_STANDARD_WITNESS_SCRIPT_SIZE};
use mastercoin_pqsb::template::{count_op_return_outputs, witness_stack};
use mastercoin_pqsb::*;
use mastercoin_wire::script::{p2pkh_script_pubkey, parse_omni_class_c_script};
use mastercoin_wire::tx::{OutPoint, Transaction};

const MTP: u32 = 1_796_000_000;
const FUNDING_VALUE: u64 = 100_000;

/// Simple Send (type 0) shaped payload bytes for property-id 2 — the
/// exact Omni semantics do not matter for the prototype path; what
/// matters is that the payload round-trips through the Class C slot.
fn omni_payload() -> Vec<u8> {
    vec![
        0, 0, // version
        0, 0, // type 0 = Simple Send
        0, 0, 0, 2, // property id
        0, 0, 0, 0, 0x98, 0x96, 0x80, 0, // amount
    ]
}

struct Fixture {
    puzzle: PuzzleParams,
    commitments: CommitmentPool,
    witness_script: Vec<u8>,
    wrapper: P2shP2wshWrapper,
    prover: DistanceProver,
    template: Transaction,
}

fn fixture() -> Fixture {
    let puzzle = PuzzleParams::prototype_test();
    let secrets = SecretPool::from_seed(&[0x5A; 32], puzzle.pool_size).unwrap();
    let commitments = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
    let witness_script = build_prototype_witness_script(&commitments, &puzzle).unwrap();
    let wrapper = wrap_p2sh_p2wsh(&witness_script).unwrap();
    let template = build_class_c_template(
        &ClassCTemplateArgs {
            // The prevout being spent is a (fictional) funding output
            // paying `wrapper.script_pubkey`; Gate 1 proves that
            // attribution against a real omnicored on regtest.
            lock_prevout: OutPoint {
                txid: [0xAB; 32],
                vout: 0,
            },
            wrapper: wrapper.clone(),
            recipient_script_pubkey: p2pkh_script_pubkey(&[0x66; 20]),
            recipient_value_sats: 546,
            omni_payload: omni_payload(),
            change: Some((p2pkh_script_pubkey(&[0x77; 20]), 90_000)),
        },
        MTP,
    )
    .unwrap();
    let prover = DistanceProver::new(secrets, puzzle).unwrap();
    Fixture {
        puzzle,
        commitments,
        witness_script,
        wrapper,
        prover,
        template,
    }
}

#[test]
fn full_prototype_spend_path_at_low_difficulty() {
    let f = fixture();

    // --- lock construction honesty -------------------------------------
    assert!(f.witness_script.len() <= MAX_STANDARD_WITNESS_SCRIPT_SIZE);
    assert!(count_ops(&f.witness_script).unwrap() <= MAX_OPS_PER_SCRIPT);
    assert_eq!(f.wrapper.script_pubkey.len(), 23, "P2SH funding output");

    // --- template shape -------------------------------------------------
    assert_eq!(count_op_return_outputs(&f.template), 1);
    assert_eq!(
        parse_omni_class_c_script(&f.template.outputs[0].script_pubkey).unwrap(),
        omni_payload().as_slice()
    );
    let recipient_vout = f.template.outputs.len() - 1;
    assert_eq!(f.template.outputs[recipient_vout].value, 546);

    // --- grind on locktime/sequence only --------------------------------
    let hit = grind_transaction(
        &f.template,
        0,
        &f.witness_script,
        FUNDING_VALUE,
        &f.prover,
        MTP,
        1_000_000,
    )
    .expect("prototype parameters should grind in well under the budget");
    eprintln!(
        "grind hit after {} trial(s): locktime={} sequence={:#010x} mu={}",
        hit.trials, hit.nonce.locktime, hit.nonce.sequence_vin0, hit.selection.mu
    );
    hit.nonce.validate(MTP).unwrap();
    assert!(hit.selection.mu <= f.puzzle.max_mu && hit.selection.mu >= 1);
    // Grind changed nothing but the two nonce fields.
    assert_eq!(hit.candidate.outputs, f.template.outputs);
    assert_eq!(count_op_return_outputs(&hit.candidate), 1);

    // --- prove (selection already audited; assemble openings) -----------
    let witness = f.prover.assemble_pairs(&hit.selection).unwrap();
    assert_eq!(witness.items.len(), f.puzzle.positions);
    assert!(witness.items.iter().all(|i| i.len() == 32));

    // --- verify: mirror checks + script execution -----------------------
    let catches =
        verify_prototype_spend(&f.puzzle, &f.commitments, &hit.digests, &witness)
            .unwrap()
            .expect("freshly proved spend must verify");
    assert_eq!(
        catches.iter().map(|c| c.pool_index).collect::<Vec<_>>(),
        hit.selection
            .catches
            .iter()
            .map(|c| c.pool_index)
            .collect::<Vec<_>>()
    );
    assert!(verify_with_script(
        &f.puzzle,
        &f.commitments,
        &f.witness_script,
        &hit.digests,
        &witness
    )
    .unwrap());

    // --- finalize ---------------------------------------------------------
    let final_tx = finalize_spend(&hit, &witness, &f.witness_script).unwrap();
    assert_eq!(final_tx.lock_time, hit.nonce.locktime);
    assert_eq!(final_tx.inputs[0].sequence, hit.nonce.sequence_vin0);
    assert_eq!(final_tx.inputs[0].script_sig, f.wrapper.script_sig());
    assert_eq!(
        final_tx.inputs[0].witness,
        witness_stack(&witness, &f.witness_script)
    );
    assert_eq!(
        final_tx.inputs[0].witness.last().unwrap(),
        &f.witness_script,
        "P2WSH witness script is the final witness item"
    );
    // Serializes as a well-formed SegWit transaction; the grind nonce is
    // inside the txid preimage fields, so a restamped nonce re-ids it.
    let raw = final_tx.serialize();
    assert!(raw.len() > f.witness_script.len());
    assert_eq!(final_tx.txid_hex().len(), 64);
    eprintln!(
        "final tx: {} bytes serialized with witness, {} vB, txid {}",
        raw.len(),
        final_tx.vsize(),
        final_tx.txid_hex()
    );

    // Re-deriving digests from the finalized tx (witness ignored by
    // BIP 143 except scriptCode) reproduces the hit's chain.
    let digests = chained_bip143_digests(
        &final_tx,
        0,
        &f.witness_script,
        FUNDING_VALUE,
        f.puzzle.positions,
    )
    .unwrap();
    assert_eq!(digests, hit.digests);
}

#[test]
fn forgery_attempts_against_a_real_hit_fail() {
    let f = fixture();
    let hit = grind_transaction(
        &f.template,
        0,
        &f.witness_script,
        FUNDING_VALUE,
        &f.prover,
        MTP,
        1_000_000,
    )
    .unwrap();
    let witness = f.prover.assemble_pairs(&hit.selection).unwrap();
    assert!(verify_with_script(
        &f.puzzle,
        &f.commitments,
        &f.witness_script,
        &hit.digests,
        &witness
    )
    .unwrap());

    // Redirect attempt: pay a different recipient with the same witness.
    // The sighash chain changes; the old openings must not carry over.
    // (At prototype L a *fresh grind* against the redirected template is
    // cheap — that is exactly the 80-96-bit cost at production profiles;
    // reusing the victim's nonce/witness for free is what must fail.)
    let mut redirected = hit.candidate.clone();
    let last = redirected.outputs.len() - 1;
    redirected.outputs[last].script_pubkey = p2pkh_script_pubkey(&[0x99; 20]);
    let redirected_digests = chained_bip143_digests(
        &redirected,
        0,
        &f.witness_script,
        FUNDING_VALUE,
        f.puzzle.positions,
    )
    .unwrap();
    assert_ne!(redirected_digests, hit.digests);
    // The selection the prover makes for the victim's digests, replayed
    // against the redirected digests, verifies only if the same openings
    // happen to catch the new chain at every position. With h=3 and the
    // fixed witness this is a concrete deterministic check of *this*
    // fixture: assert the mirror's verdict matches a from-scratch
    // per-position predicate recomputation (no trusting the mirror with
    // its own answer).
    let pairs = chained_pairs(&redirected_digests);
    let mut expect_ok = true;
    for (pos, pair) in pairs.iter().enumerate() {
        let d = mastercoin_pqsb::distance::challenge_d(pair);
        let idx = hit.selection.catches[pos].pool_index;
        let ok = mastercoin_pqsb::distance::catch_at(
            idx,
            f.prover.pool().scalar(idx),
            d,
            f.puzzle.half_width,
        )
        .is_some();
        expect_ok &= ok;
    }
    let mirror = verify_prototype_spend(&f.puzzle, &f.commitments, &redirected_digests, &witness)
        .unwrap()
        .is_some();
    // The mirror additionally enforces the mu bound, so it may refuse
    // where the raw per-position predicate would pass — but it must
    // never accept what the raw predicate rejects.
    assert!(
        !mirror || expect_ok,
        "mirror accepted a redirect the raw predicate rejects"
    );
    if !expect_ok {
        assert!(!mirror, "replayed witness must not verify after a redirect");
    }
    // And one fully deterministic forgery that can never verify: corrupt
    // one opening while keeping it a pool member for a *different*
    // position by duplicating another opening (distinctness refusal).
    let mut dup = witness.clone();
    dup.items[0] = dup.items[1].clone();
    assert_eq!(
        verify_prototype_spend(&f.puzzle, &f.commitments, &hit.digests, &dup).unwrap(),
        None
    );

    // Restamping an arbitrary nonce (skipping the grind) does not, in
    // general, catch: verify the grinder's contract that sequential
    // trial nonces before the hit do not verify with any selection the
    // prover can make (select returns None or an over-mu selection).
    if hit.trials > 1 {
        let earlier = nonce_at(MTP, 0).unwrap();
        let cand = stamp_nonce(&f.template, earlier).unwrap();
        let digests = chained_bip143_digests(
            &cand,
            0,
            &f.witness_script,
            FUNDING_VALUE,
            f.puzzle.positions,
        )
        .unwrap();
        let sel = f.prover.select_pairs(&chained_pairs(&digests)).unwrap();
        if let Some(sel) = sel {
            // Only acceptable explanation: it caught but the grinder
            // passed it over because mu exceeded the bound.
            assert!(sel.mu > f.puzzle.max_mu, "trial 0 was skipped for no reason");
        }
    }
}

#[test]
fn template_keeps_op_return_free_under_grind_fields() {
    let f = fixture();
    // Hold every output fixed and sweep the two grind fields directly:
    // the OP_RETURN slot count and payload bytes must not move.
    for trial in [0u64, 1, 2, 3, 100] {
        let nonce: GrindNonce = nonce_at(MTP, trial).unwrap();
        let tx = stamp_nonce(&f.template, nonce).unwrap();
        assert_eq!(count_op_return_outputs(&tx), 1);
        assert_eq!(
            parse_omni_class_c_script(&tx.outputs[0].script_pubkey).unwrap(),
            omni_payload().as_slice()
        );
    }
}
