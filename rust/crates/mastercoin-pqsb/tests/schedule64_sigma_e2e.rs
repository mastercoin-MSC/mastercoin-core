//! End-to-end Sigma/schedule-6.4 test (issue #65): honest spend at
//! published shape (N=105, h=8, c=3) plus the canonical forgery
//! attempts, each asserted to fail **at script evaluation** (the
//! interpreter's CHECKSIG path runs real BIP 143 sighashes and
//! secp256k1 verification), not only in the off-chain mirror.
//!
//! SECURITY PARAMETERS: the grind runs at `TEST_D_LENGTHS`
//! (D = 59 at every position -- the loosest published length), so
//! an honest hit needs only hundreds of trials. The *production*
//! profiles are 80-96 bits of in-flight forgery resistance
//! (~150-bit at rest): see the crate header. PQSB-SegWit protects a
//! spend at 80-96 bits of classical forgery resistance while
//! unconfirmed in the mempool; Config A remains Mastercoin's
//! documented high-assurance treasury line and is not superseded
//! by this work. Nothing is broadcast; all values are fixtures.

use mastercoin_pqsb::grinder::stamp_nonce;
use mastercoin_pqsb::script_eval::{encode_script_num, eval_witness_script_ctx, EvalContext};
use mastercoin_pqsb::sigma::{
    canonical_low_scalar, l_omega, parse_der_sig, short_sig_bytes, sigma_bytes, t_range,
};
use mastercoin_pqsb::template::witness_stack;
use mastercoin_pqsb::*;
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::script::p2pkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction};
use mastercoin_wire::Network;

const MTP: u32 = 1_796_000_000;
const FUNDING_VALUE: u64 = 100_000;

fn omni_payload() -> Vec<u8> {
    vec![0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0x98, 0x96, 0x80, 0]
}

struct Fixture {
    prover: DistanceProver,
    commitments: CommitmentPool,
    script: Vec<u8>,
    ordinary_sk: SecretKey,
    template: Transaction,
}

fn fixture() -> Fixture {
    let secrets = SecretPool::from_seed(&[0xA5; 32], 105).unwrap();
    let canon = canonical_pool(&secrets).unwrap();
    let commitments = CommitmentPool::new(sigma_commitments(&canon)).unwrap();
    let ordinary_sk = SecretKey::from_bytes([0x24; 32], Network::Regtest).unwrap();
    let script = build_schedule64_witness_script(
        &commitments,
        &ordinary_sk.compressed_pubkey(),
        &TEST_D_LENGTHS,
    )
    .unwrap();
    assert_eq!(script.len(), mastercoin_pqsb::params::WITNESS_SCRIPT_LEN);
    let wrapper = wrap_p2sh_p2wsh(&script).unwrap();
    let template = build_class_c_template(
        &ClassCTemplateArgs {
            lock_prevout: OutPoint {
                txid: [0xCD; 32],
                vout: 0,
            },
            wrapper,
            recipient_script_pubkey: p2pkh_script_pubkey(&[0x66; 20]),
            recipient_value_sats: 546,
            omni_payload: omni_payload(),
            change: Some((p2pkh_script_pubkey(&[0x77; 20]), 90_000)),
        },
        MTP,
    )
    .unwrap();
    // mu bound 1: the released ordering must be the unique arrangement.
    let puzzle = PuzzleParams::new(105, 8, l_omega(31), 1).unwrap();
    let prover = DistanceProver::new(canon, puzzle).unwrap();
    Fixture {
        prover,
        commitments,
        script,
        ordinary_sk,
        template,
    }
}

struct Hit {
    candidate: Transaction,
    digests: Vec<[u8; 32]>,
    selection: mastercoin_pqsb::prover::PositionSelection,
    witness: SpendWitness,
    trials: u64,
}

fn grind_hit(f: &Fixture) -> Hit {
    for trial in 0..1_000_000u64 {
        let nonce = nonce_at(MTP, trial).unwrap();
        let candidate = stamp_nonce(&f.template, nonce).unwrap();
        let digests = chained_bip143_digests(&candidate, 0, &f.script, FUNDING_VALUE, 8).unwrap();
        let pairs = mastercoin_pqsb::distance::chained_pairs(&digests);
        if let Some(selection) = f
            .prover
            .select_pairs_exact(&pairs, &TEST_D_LENGTHS)
            .unwrap()
        {
            if selection.mu <= 1 {
                let witness = f
                    .prover
                    .assemble_sigma(&selection, &digests, &TEST_D_LENGTHS, &f.ordinary_sk)
                    .unwrap();
                return Hit {
                    candidate,
                    digests,
                    selection,
                    witness,
                    trials: trial + 1,
                };
            }
        }
    }
    panic!("test grind exhausted (should not happen at D=59 lengths)");
}

fn ctx<'a>(tx: &'a Transaction) -> EvalContext<'a> {
    EvalContext {
        tx,
        input_index: 0,
        amount_sats: FUNDING_VALUE,
    }
}

fn slot_idx(slot: WitnessSlot) -> usize {
    schedule64_witness_layout()
        .into_iter()
        .position(|s| s == slot)
        .unwrap()
}

fn evals_true(f: &Fixture, tx: &Transaction, items: &[Vec<u8>]) -> bool {
    eval_witness_script_ctx(&f.script, items, Some(&ctx(tx))) == Ok(true)
}

/// One grind shared by every test in this binary (the search is
/// the expensive part, especially in debug builds under CI).
fn shared() -> &'static (Fixture, Hit) {
    static SHARED: std::sync::OnceLock<(Fixture, Hit)> = std::sync::OnceLock::new();
    SHARED.get_or_init(|| {
        let f = fixture();
        let hit = grind_hit(&f);
        (f, hit)
    })
}

#[test]
fn honest_sigma_spend_evaluates_and_mirrors() {
    let (f, hit) = shared();
    eprintln!(
        "sigma grind hit after {} trials; selected {:?}; mu={}",
        hit.trials,
        hit.selection
            .catches
            .iter()
            .map(|c| c.pool_index)
            .collect::<Vec<_>>(),
        hit.selection.mu
    );
    assert_eq!(hit.selection.mu, 1);
    assert_eq!(hit.witness.items.len(), 44);
    assert!(hit.witness.items.iter().all(|i| i.len() <= 80));

    // On-chain enforcement: script evaluation with real CHECKSIG.
    assert!(evals_true(f, &hit.candidate, &hit.witness.items));
    // Mirror agrees and reconstructs the same catches.
    let catches = verify_sigma_spend(
        &f.commitments,
        &f.script,
        &hit.digests,
        &hit.witness,
        &TEST_D_LENGTHS,
        1,
    )
    .unwrap()
    .expect("honest spend must mirror-verify");
    assert_eq!(
        catches.iter().map(|c| c.pool_index).collect::<Vec<_>>(),
        hit.selection
            .catches
            .iter()
            .map(|c| c.pool_index)
            .collect::<Vec<_>>()
    );
    assert!(verify_sigma_with_script(
        &f.commitments,
        &f.script,
        &hit.digests,
        &hit.witness,
        &TEST_D_LENGTHS,
        1,
        &ctx(&hit.candidate),
    )
    .unwrap());

    // Finalized shape: witness stack is the 44 items + script.
    let mut final_tx = hit.candidate.clone();
    final_tx.inputs[0].witness = witness_stack(&hit.witness, &f.script);
    assert_eq!(final_tx.inputs[0].witness.len(), 45);
    assert_eq!(final_tx.inputs[0].witness.last().unwrap(), &f.script);
    let raw = final_tx.serialize();
    eprintln!(
        "final sigma tx: {} bytes, {} vB, txid {}",
        raw.len(),
        final_tx.vsize(),
        final_tx.txid_hex()
    );
    // Chained digests recompute from the finalized transaction.
    let recomputed = chained_bip143_digests(&final_tx, 0, &f.script, FUNDING_VALUE, 8).unwrap();
    assert_eq!(recomputed, hit.digests);
}

#[test]
fn canonical_attacks_fail_at_script_evaluation() {
    let (f, hit) = shared();
    assert!(evals_true(f, &hit.candidate, &hit.witness.items));
    let good = hit.witness.items.clone();
    let mirror = |items: &[Vec<u8>]| {
        verify_sigma_spend(
            &f.commitments,
            &f.script,
            &hit.digests,
            &SpendWitness {
                items: items.to_vec(),
            },
            &TEST_D_LENGTHS,
            1,
        )
        .unwrap()
    };

    // 1. Stranger opening: a well-formed Sigma for a scalar that is
    // not in the pool. Script: HASH160 vs removed commitment fails.
    {
        let stranger_pool = SecretPool::from_seed(&[0xEE; 32], 1).unwrap();
        let stranger = canonical_low_scalar(stranger_pool.scalar(0));
        assert!(f
            .commitments
            .index_of_opening(&sigma_bytes(&stranger))
            .is_none());
        let mut items = good.clone();
        items[slot_idx(WitnessSlot::Sigma(1))] = sigma_bytes(&stranger);
        assert!(!evals_true(f, &hit.candidate, &items), "stranger opening");
        assert_eq!(mirror(&items), None);
    }

    // 2. Duplicate opening: position 2 presents position 1's Sigma.
    // Script: the commitment removed at position 2 is a different
    // pool entry (each leaves once), so HASH160 fails.
    {
        let mut items = good.clone();
        items[slot_idx(WitnessSlot::Sigma(2))] = items[slot_idx(WitnessSlot::Sigma(1))].clone();
        assert!(!evals_true(f, &hit.candidate, &items), "duplicate opening");
        assert_eq!(mirror(&items), None);
    }

    // 3. Tampered digest: redirect 1 sat / recipient after the grind.
    // Script: the paired CHECKSIGs now see different sighashes.
    {
        let mut tampered = hit.candidate.clone();
        let last = tampered.outputs.len() - 1;
        tampered.outputs[last].value += 1;
        assert!(!evals_true(f, &tampered, &good), "tampered digest (value)");
        let mut tampered2 = hit.candidate.clone();
        let last = tampered2.outputs.len() - 1;
        tampered2.outputs[last].script_pubkey = p2pkh_script_pubkey(&[0x99; 20]);
        assert!(
            !evals_true(f, &tampered2, &good),
            "tampered digest (recipient)"
        );
    }

    // 4a. Wrong scalar value at the same length: T_1 with t+1 (same
    // DER length, so OP_SIZE passes -- the CHECKSIGVERIFY is what
    // must fail).
    {
        let t_item = &good[slot_idx(WitnessSlot::T(1))];
        let (_, t) = parse_der_sig(&t_item[..t_item.len() - 1]).unwrap();
        let (lo, hi) = t_range(TEST_D_LENGTHS[0]);
        let t_bad = if t < hi {
            t.add_wrapping(mastercoin_pqsb::U256::ONE).0
        } else {
            assert!(t > lo);
            t.sub_wrapping(mastercoin_pqsb::U256::ONE).0
        };
        let bad_item = short_sig_bytes(t_bad);
        assert_eq!(bad_item.len(), t_item.len());
        let mut items = good.clone();
        items[slot_idx(WitnessSlot::T(1))] = bad_item;
        assert!(!evals_true(f, &hit.candidate, &items), "wrong scalar t");
        assert_eq!(mirror(&items), None);
    }

    // 4b. Wrong pool scalar: open a different (unselected) pool
    // entry at position 1 with its correct pool depth. The hash
    // check passes; the distance CHECKSIGs (keys derived for the
    // original scalar) must fail.
    {
        let selected: Vec<usize> = hit.selection.catches.iter().map(|c| c.pool_index).collect();
        let plan = simulate_pool_rule(&selected, 105).unwrap();
        let used: Vec<usize> = selected
            .iter()
            .copied()
            .chain(plan.pin_entries.iter().copied())
            .collect();
        let stranger_entry = (0..105).find(|e| !used.contains(e)).unwrap();
        let mut items = good.clone();
        items[slot_idx(WitnessSlot::Sigma(1))] =
            sigma_bytes(f.prover.pool().scalar(stranger_entry));
        // Position 1 removes from the untouched pool: depth = index.
        items[slot_idx(WitnessSlot::W(1))] = encode_script_num(stranger_entry as i64);
        assert!(!evals_true(f, &hit.candidate, &items), "wrong pool scalar");
        assert_eq!(mirror(&items), None);
    }

    // 5. Out-of-bound t: t = L + 1 needs one more DER payload byte,
    // so |T| = D + 1 and OP_SIZE/EQUALVERIFY fails inside block 1
    // (an in-script Ok(false), before any T signature check).
    {
        let (_, hi) = t_range(TEST_D_LENGTHS[0]);
        let big = short_sig_bytes(hi.add_wrapping(mastercoin_pqsb::U256::ONE).0);
        assert_eq!(big.len(), TEST_D_LENGTHS[0] as usize + 1);
        let mut items = good.clone();
        items[slot_idx(WitnessSlot::T(1))] = big;
        assert_eq!(
            eval_witness_script_ctx(&f.script, &items, Some(&ctx(&hit.candidate))),
            Ok(false),
            "out-of-bound t must fail the in-script SIZE check"
        );
        assert_eq!(mirror(&items), None);
    }

    // 6. Mu violation (permutation): swap the full groups of
    // positions 1 and 2 and recompute every witness number for the
    // swapped selection, keeping only the disclosed tags. The
    // fixture's arrangement count is 1, so the swapped order
    // cannot satisfy distance + pins with the disclosed material:
    // script evaluation must fail (and the mirror agrees).
    {
        let mut swapped: Vec<usize> = hit.selection.catches.iter().map(|c| c.pool_index).collect();
        swapped.swap(0, 1);
        let mut items = good.clone();
        for slot_kind in 0..4 {
            let (s1, s2) = match slot_kind {
                0 => (WitnessSlot::T(1), WitnessSlot::T(2)),
                1 => (WitnessSlot::A(1), WitnessSlot::A(2)),
                2 => (WitnessSlot::Sigma(1), WitnessSlot::Sigma(2)),
                _ => (WitnessSlot::B(1), WitnessSlot::B(2)),
            };
            let (i1, i2) = (slot_idx(s1), slot_idx(s2));
            items.swap(i1, i2);
        }
        match simulate_pool_rule(&swapped, 105) {
            Some(plan) => {
                // Attacker recomputes all depths for the swap...
                for l in 1..=8u8 {
                    items[slot_idx(WitnessSlot::W(l))] =
                        encode_script_num(plan.depths[(l - 1) as usize] as i64);
                }
                // ...but the pins then remove different entries
                // than the disclosed tags authenticate (mu = 1).
                let orig = simulate_pool_rule(
                    &hit.selection
                        .catches
                        .iter()
                        .map(|c| c.pool_index)
                        .collect::<Vec<_>>(),
                    105,
                )
                .unwrap();
                assert_ne!(
                    plan.pin_entries, orig.pin_entries,
                    "swap must move at least one pin off the disclosed entries"
                );
            }
            None => {
                // Swapped selection is not even pool-valid; any
                // numbers the attacker picks remove wrong entries.
            }
        }
        assert!(
            !evals_true(f, &hit.candidate, &items),
            "permuted openings (mu)"
        );
        assert_eq!(mirror(&items), None);
    }
}

#[test]
fn sigma_release_burns_lock_first() {
    let (f, hit) = shared();
    // The fixture prover matches Bits80's pool/positions/mu shape;
    // prove_sigma_with_lock will exact-select at Bits80 lengths
    // (D_1 = 56) against these digests -- hit or miss, the lock
    // must end burned and refuse a second release.
    let mut lock = OneTimeLock::new(
        PqsbParams::new(
            mastercoin_pqsb::params::SecurityProfile::Bits80,
            Network::Regtest,
        )
        .unwrap(),
    );
    let _ = f
        .prover
        .prove_sigma_with_lock(&mut lock, &hit.digests, &f.ordinary_sk);
    assert_eq!(lock.state(), mastercoin_pqsb::lock::LockState::Burned);
    assert_eq!(
        f.prover
            .prove_sigma_with_lock(&mut lock, &hit.digests, &f.ordinary_sk),
        Err(mastercoin_pqsb::PqsbError::LockAlreadyUsed)
    );
}
