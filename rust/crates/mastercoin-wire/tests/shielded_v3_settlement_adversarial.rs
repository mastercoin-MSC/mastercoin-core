//! Adversarial settlement tests for `shielded v3`, through the public API only.
//!
//! The unit tests in `shielded_v3_settlement.rs` cover each gate with a one-input spend. These
//! cover what is left around them: multi-input bundles, a second input that fails, signed-field
//! tampering, WOTS+ leaf aliasing, value conservation, the same note deposited twice, partial
//! rollbacks, and damaged snapshots.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::pq_hash::{HashMerkleKeypair, ZeroizingSeed};
use mastercoin_wire::shielded_v3::*;
use mastercoin_wire::shielded_v3_settlement::*;

const COIN: u64 = 100_000_000;
const ASSET: u32 = 3;
const NET: ShieldedV3Network = ShieldedV3Network::Mainnet;

type Witness = (NoteOpeningV3, ZeroizingSeed);

fn seed(byte: u8) -> ZeroizingSeed {
    ZeroizingSeed::from_mut_array(&mut [byte; 32]).unwrap()
}

struct Owner {
    keys: HashMerkleKeypair,
    seed_byte: u8,
}

impl Owner {
    fn new(seed_byte: u8) -> Self {
        Self {
            keys: HashMerkleKeypair::from_zeroizing_seed(&seed(seed_byte), 3).unwrap(),
            seed_byte,
        }
    }

    fn prf(&self) -> ZeroizingSeed {
        derive_nullifier_prf_seed(&seed(self.seed_byte)).unwrap()
    }

    fn note_of(&self, asset_id: u32, amount: u64, blinding: u8) -> NoteOpeningV3 {
        NoteOpeningV3::new(
            asset_id,
            amount,
            self.keys.root(),
            prf_seed_hash_v3(&self.prf()),
            [blinding; 32],
        )
        .unwrap()
    }

    fn note(&self, amount: u64, blinding: u8) -> NoteOpeningV3 {
        self.note_of(ASSET, amount, blinding)
    }
}

/// One input: who owns the note, the note, its tree position and the signature leaf to use.
struct Spend<'a> {
    owner: &'a Owner,
    note: &'a NoteOpeningV3,
    position: u32,
    leaf: u32,
}

/// Registry plus a full tree with the same append history, which supplies Merkle proofs.
struct Pool {
    registry: SettlementRegistryV3,
    tree: SparseNoteTreeV3,
    deposits: u32,
}

impl Pool {
    fn new() -> Self {
        Self {
            registry: SettlementRegistryV3::new_with_network(NET),
            tree: SparseNoteTreeV3::new(),
            deposits: 0,
        }
    }

    fn settle(&mut self, bundle: &ShieldedV3Bundle, w: &[Witness], outs: &[NoteOpeningV3]) -> bool {
        // Simulate the node's L1 watcher for honest test bundles: settlement binds a
        // deposit's claimed value to the registry's observed record for the referenced
        // outpoint (issue #483), so record that outpoint at the claimed value first.
        // Attack bundles for #483 are settled directly against a registry, never here.
        if let Some(id) = bundle.l1_deposit_id {
            self.registry
                .observe_l1_deposit(id, bundle.asset_id, bundle.public_deposit_amount)
                .unwrap();
        }
        let settled = settle_bundle(bundle, w, outs, &mut self.registry).unwrap();
        if settled {
            for commitment in &bundle.output_commitments {
                self.tree.append(*commitment).unwrap();
            }
        }
        settled
    }

    /// Deposit `note` from a new L1 output and return its tree position.
    fn deposit(&mut self, note: &NoteOpeningV3) -> u32 {
        self.deposits += 1;
        let outs = [note.clone()];
        let mut bundle = self.unsigned(&[], &outs, note.amount, 0);
        bundle.asset_id = note.asset_id;
        assert!(self.settle(&bundle, &[], &outs));
        self.registry.note_count() - 1
    }

    fn unsigned(
        &self,
        spends: &[Spend],
        outs: &[NoteOpeningV3],
        deposit: u64,
        withdraw: u64,
    ) -> ShieldedV3Bundle {
        let inputs = spends
            .iter()
            .map(|s| {
                let commitment = s.note.commitment().unwrap();
                ShieldedV3AuthorizedInput {
                    merkle_proof: self.tree.prove(s.position).unwrap(),
                    nullifier: derive_nullifier_v3(&s.owner.prf(), &commitment, s.position)
                        .unwrap(),
                    owner_pq_root: s.owner.keys.root(),
                    pq_signature: s.owner.keys.sign_at_leaf(s.leaf, &[9; 32]).unwrap(),
                }
            })
            .collect();
        ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network: NET,
            asset_id: ASSET,
            anchor_root: self.tree.root(),
            inputs,
            output_commitments: outs.iter().map(|o| o.commitment().unwrap()).collect(),
            public_deposit_amount: deposit,
            public_withdraw_amount: withdraw,
            public_binding_context: sha256(b"adversarial-test"),
            l1_deposit_id: (deposit > 0).then(|| L1DepositId {
                txid: [0xd0; 32],
                vout: self.deposits,
            }),
        }
    }

    fn bundle(
        &self,
        spends: &[Spend],
        outs: &[NoteOpeningV3],
        deposit: u64,
        withdraw: u64,
    ) -> (ShieldedV3Bundle, Vec<Witness>) {
        let mut bundle = self.unsigned(spends, outs, deposit, withdraw);
        // The sighash does not cover signatures, so it is unchanged by signing. It does refuse
        // structurally invalid bundles, whose placeholder signatures are then left in place.
        if let Ok(sighash) = bundle.sighash() {
            for (input, s) in bundle.inputs.iter_mut().zip(spends) {
                input.pq_signature = s.owner.keys.sign_at_leaf(s.leaf, &sighash).unwrap();
            }
        }
        let witnesses = spends
            .iter()
            .map(|s| (s.note.clone(), s.owner.prf()))
            .collect();
        (bundle, witnesses)
    }
}

fn refused(result: Result<bool, mastercoin_wire::error::WireError>) -> bool {
    !matches!(result, Ok(true))
}

#[test]
fn a_bad_second_input_leaves_the_registry_untouched() {
    let alice = Owner::new(0x51);
    let notes: Vec<_> = (1..=3)
        .map(|i| alice.note(i * COIN, 0x70 + i as u8))
        .collect();
    let mut pool = Pool::new();
    let pos: Vec<_> = notes.iter().map(|n| pool.deposit(n)).collect();
    let spend = |i: usize, leaf| Spend {
        owner: &alice,
        note: &notes[i],
        position: pos[i],
        leaf,
    };

    let (first, w) = pool.bundle(&[spend(0, 0)], &[], 0, COIN);
    assert!(pool.settle(&first, &w, &[]));
    let before = pool.registry.clone();

    // Already spent note, already used signature leaf, then each repeated inside one bundle.
    for (a, b, total) in [
        (spend(1, 1), spend(0, 2), 3 * COIN),
        (spend(1, 1), spend(2, 0), 5 * COIN),
        (spend(1, 1), spend(1, 2), 4 * COIN),
        (spend(1, 1), spend(2, 1), 5 * COIN),
    ] {
        let label = format!(
            "notes {}/{} leaves {}/{}",
            a.position, b.position, a.leaf, b.leaf
        );
        let (bundle, w) = pool.bundle(&[a, b], &[], 0, total);
        let result = settle_bundle(&bundle, &w, &[], &mut pool.registry);
        assert!(refused(result), "{label}");
        assert_eq!(pool.registry, before, "{label}");
    }

    // Control: the same two notes settle with two unused leaves.
    let (good, w) = pool.bundle(&[spend(1, 1), spend(2, 2)], &[], 0, 5 * COIN);
    assert!(pool.settle(&good, &w, &[]));
}

#[test]
fn every_signed_field_is_covered_by_the_signature() {
    let alice = Owner::new(0x51);
    let note = alice.note(2 * COIN, 0x71);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let top_up = [alice.note(3 * COIN, 0x72)];
    pool.deposits += 1;
    let (good, w) = pool.bundle(&[spend], &top_up, COIN, 0);

    let tampers: [(&str, fn(&mut ShieldedV3Bundle)); 10] = [
        ("network", |b| b.network = ShieldedV3Network::Signet),
        ("asset", |b| b.asset_id += 1),
        ("anchor", |b| b.anchor_root[0] ^= 1),
        ("nullifier", |b| b.inputs[0].nullifier[0] ^= 1),
        ("output", |b| b.output_commitments[0][0] ^= 1),
        ("deposit amount", |b| b.public_deposit_amount += 1),
        ("withdraw amount", |b| b.public_withdraw_amount += 1),
        ("binding context", |b| b.public_binding_context[0] ^= 1),
        ("L1 txid", |b| {
            b.l1_deposit_id.as_mut().unwrap().txid[0] ^= 1
        }),
        ("L1 vout", |b| b.l1_deposit_id.as_mut().unwrap().vout += 1),
    ];
    for (field, tamper) in tampers {
        let mut bad = good.clone();
        tamper(&mut bad);
        // Checked on public authorization alone, so no registry gate can mask a gap here.
        assert!(
            refused(bad.verify_public_authorization(&Default::default())),
            "{field} can be changed after signing"
        );
    }
    assert!(good
        .verify_public_authorization(&Default::default())
        .unwrap());
    assert!(pool.settle(&good, &w, &top_up));
}

#[test]
fn a_leaf_index_cannot_be_aliased_to_look_unused() {
    let alice = Owner::new(0x51);
    let note = alice.note(COIN, 0x71);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let (good, w) = pool.bundle(&[spend], &[], 0, COIN);
    // The tree has 8 leaves, so 8 and 16 share leaf 0's path bits.
    for alias in [1, 8, 16, 1 << 31] {
        for height in [good.inputs[0].pq_signature.height, 10] {
            let mut bad = good.clone();
            bad.inputs[0].pq_signature.leaf_index = alias;
            bad.inputs[0].pq_signature.height = height;
            let result = settle_bundle(&bad, &w, &[], &mut pool.registry);
            assert!(refused(result), "leaf 0 passed as {alias}, height {height}");
        }
    }
    assert!(pool.settle(&good, &w, &[]));
}

#[test]
fn value_must_balance_exactly() {
    let alice = Owner::new(0x51);
    let note = alice.note(2 * COIN, 0x71);
    let max = alice.note(MAX_SHIELDED_V3_AMOUNT, 0x72);
    let other_asset = alice.note_of(ASSET + 1, 2 * COIN, 0x74);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    pool.deposits += 1;
    let before = pool.registry.clone();
    let spend = || Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };

    let cases: [(&str, Vec<Spend>, Vec<NoteOpeningV3>, u64, u64); 5] = [
        ("one unit too many", vec![spend()], vec![], 0, 2 * COIN + 1),
        ("one unit too few", vec![spend()], vec![], 0, 2 * COIN - 1),
        ("another asset", vec![spend()], vec![other_asset], 0, 0),
        ("no input", vec![], vec![note.clone()], COIN, 0),
        (
            "balanced but over the maximum",
            vec![spend()],
            vec![max, alice.note(2 * COIN, 0x73)],
            MAX_SHIELDED_V3_AMOUNT,
            0,
        ),
    ];
    for (label, spends, outs, deposit, withdraw) in cases {
        let (bundle, w) = pool.bundle(&spends, &outs, deposit, withdraw);
        let result = settle_bundle(&bundle, &w, &outs, &mut pool.registry);
        assert!(refused(result), "{label}");
        assert_eq!(pool.registry, before, "{label}");
    }

    let (good, w) = pool.bundle(&[spend()], &[], 0, 2 * COIN);
    assert!(refused(settle_bundle(&good, &[], &[], &mut pool.registry)));
    assert!(pool.settle(&good, &w, &[]));
}

#[test]
fn the_same_note_deposited_twice_is_spendable_exactly_twice() {
    // Two L1 deposits can fund identical notes. They share a commitment, so only the tree
    // position keeps their nullifiers apart.
    let alice = Owner::new(0x51);
    let note = alice.note(50 * COIN, 0x31);
    let mut pool = Pool::new();
    let positions = [pool.deposit(&note), pool.deposit(&note)];
    let mut withdrawn = 0;
    for leaf in 0..6 {
        let spend = Spend {
            owner: &alice,
            note: &note,
            position: positions[leaf as usize % 2],
            leaf,
        };
        let (bundle, w) = pool.bundle(&[spend], &[], 0, note.amount);
        if pool.settle(&bundle, &w, &[]) {
            withdrawn += note.amount;
        }
    }
    assert_eq!(withdrawn, 2 * note.amount);
}

#[test]
fn partial_rollback_frees_only_the_dropped_bundles() {
    let (alice, bob) = (Owner::new(0x51), Owner::new(0x62));
    let note = alice.note(COIN, 0x71);
    let paid = [bob.note(COIN, 0x72)];
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let kept = pool.registry.clone();

    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let (pay, pay_w) = pool.bundle(&[spend], &paid, 0, 0);
    assert!(pool.settle(&pay, &pay_w, &paid));
    let after_pay = pool.registry.clone();
    let child = Spend {
        owner: &bob,
        note: &paid[0],
        position: position + 1,
        leaf: 0,
    };
    let (withdraw, withdraw_w) = pool.bundle(&[child], &[], 0, COIN);

    // Drop the payment: its output can no longer be withdrawn, the deposit is untouched,
    // and its WOTS+ leaf is pinned in `orphaned_leaf_sighashes` (issue #482).
    pool.registry.rollback_to(1).unwrap();
    assert_eq!(pool.registry.acceptance_len(), kept.acceptance_len());
    assert_eq!(pool.registry.spent_nullifier_count(), kept.spent_nullifier_count());
    assert_eq!(pool.registry.used_leaf_count(), kept.used_leaf_count());
    assert_eq!(pool.registry.used_l1_deposit_count(), kept.used_l1_deposit_count());
    assert_eq!(pool.registry.accepted_anchor_count(), kept.accepted_anchor_count());
    assert_eq!(pool.registry.note_count(), kept.note_count());
    assert_eq!(pool.registry.orphaned_leaf_count(), 1);
    assert_eq!(
        pool.registry.orphaned_leaf_sighash(&alice.keys.root(), 0),
        Some(pay.sighash().unwrap())
    );
    let after_rollback = pool.registry.clone();
    assert!(refused(settle_bundle(
        &withdraw,
        &withdraw_w,
        &[],
        &mut pool.registry
    )));
    assert_eq!(pool.registry, after_rollback);

    // The identical payment settles again (keeping the monotonic orphaned-leaf pin),
    // then the child settles.
    assert!(settle_bundle(&pay, &pay_w, &paid, &mut pool.registry).unwrap());
    assert_eq!(pool.registry.acceptance_len(), after_pay.acceptance_len());
    assert_eq!(pool.registry.note_count(), after_pay.note_count());
    assert_eq!(pool.registry.orphaned_leaf_count(), 1);
    assert!(settle_bundle(&withdraw, &withdraw_w, &[], &mut pool.registry).unwrap());

    // Drop a later deposit: the spends before it stay spent, and its L1 output is free again.
    let spent = pool.registry.clone();
    let later = [alice.note(COIN, 0x73)];
    pool.deposits += 1;
    let (deposit, _) = pool.bundle(&[], &later, COIN, 0);
    pool.registry
        .observe_l1_deposit(
            deposit.l1_deposit_id.unwrap(),
            deposit.asset_id,
            deposit.public_deposit_amount,
        )
        .unwrap();
    assert!(settle_bundle(&deposit, &[], &later, &mut pool.registry).unwrap());
    pool.registry.rollback_to(spent.acceptance_len()).unwrap();
    // Journal-derived state matches `spent` exactly; the observed-L1 record is monotonic
    // L1 fact (issue #483) and deliberately survives the rollback, so the registries
    // differ there — and that surviving record is what lets the honest deposit re-settle
    // below at the same value without a fresh observation.
    assert_eq!(pool.registry.acceptance_len(), spent.acceptance_len());
    assert_eq!(pool.registry.spent_nullifier_count(), spent.spent_nullifier_count());
    assert_eq!(pool.registry.used_leaf_count(), spent.used_leaf_count());
    assert_eq!(pool.registry.used_l1_deposit_count(), spent.used_l1_deposit_count());
    assert_eq!(pool.registry.accepted_anchor_count(), spent.accepted_anchor_count());
    assert_eq!(pool.registry.note_count(), spent.note_count());
    assert_eq!(
        pool.registry
            .observed_l1_deposit(&deposit.l1_deposit_id.unwrap()),
        Some((deposit.asset_id, deposit.public_deposit_amount))
    );
    assert!(settle_bundle(&deposit, &[], &later, &mut pool.registry).unwrap());
}

#[test]
fn a_damaged_snapshot_never_loads_as_a_different_length() {
    let alice = Owner::new(0x51);
    let note = alice.note(COIN, 0x71);
    let mut pool = Pool::new();
    let position = pool.deposit(&note);
    let spend = Spend {
        owner: &alice,
        note: &note,
        position,
        leaf: 0,
    };
    let (bundle, w) = pool.bundle(&[spend], &[], 0, COIN);
    assert!(pool.settle(&bundle, &w, &[]));

    let snapshot = pool.registry.to_bytes();
    assert_eq!(
        SettlementRegistryV3::from_bytes(&snapshot).unwrap(),
        pool.registry
    );
    for len in 0..snapshot.len() {
        assert!(
            SettlementRegistryV3::from_bytes(&snapshot[..len]).is_err(),
            "cut to {len} bytes"
        );
    }
    let mut longer = snapshot;
    longer.push(0);
    assert!(SettlementRegistryV3::from_bytes(&longer).is_err());
}

/// Issue #482 (Settlement R1 activation gate): after a rollback, a freed WOTS+ leaf MUST NOT
/// be accepted under any *different* bundle sighash (same note with different outputs OR a
/// different note), including across snapshot save/reload and repeated rollbacks, while the
/// *identical* bundle sighash remains re-settleable.
#[test]
fn post_rollback_wots_leaf_cannot_sign_a_different_bundle() {
    let alice = Owner::new(0x61);
    let bob = Owner::new(0x62);
    let carol = Owner::new(0x63);
    let n1 = alice.note(COIN, 0x81);
    let n2 = alice.note(COIN, 0x82);

    let mut pool = Pool::new();
    let pos1 = pool.deposit(&n1);
    let pos2 = pool.deposit(&n2);
    let before_spend = pool.registry.acceptance_len();

    // Build all candidate spends against the valid `before_spend` anchor (both deposits live),
    // so every refusal below is strictly due to the R1 orphaned-leaf guard and NOT an unknown anchor.
    let out_bob = [bob.note(COIN, 0x83)];
    let (b1, b1_w) = pool.bundle(
        &[Spend {
            owner: &alice,
            note: &n1,
            position: pos1,
            leaf: 0,
        }],
        &out_bob,
        0,
        0,
    );
    let out_carol = [carol.note(COIN, 0x84)];
    let (b1_prime, b1_prime_w) = pool.bundle(
        &[Spend {
            owner: &alice,
            note: &n1,
            position: pos1,
            leaf: 0,
        }],
        &out_carol,
        0,
        0,
    );
    let out_n2 = [carol.note(COIN, 0x85)];
    let (b2, b2_w) = pool.bundle(
        &[Spend {
            owner: &alice,
            note: &n2,
            position: pos2,
            leaf: 0,
        }],
        &out_n2,
        0,
        0,
    );
    let (b1_fresh_leaf, b1_fresh_w) = pool.bundle(
        &[Spend {
            owner: &alice,
            note: &n1,
            position: pos1,
            leaf: 1,
        }],
        &out_carol,
        0,
        0,
    );

    // 1. Settle B1 = spend(N1, leaf 0, output to Bob).
    assert!(pool.settle(&b1, &b1_w, &out_bob));

    // 2. Roll back B1.
    pool.registry.rollback_to(before_spend).unwrap();
    assert!(!pool.registry.is_leaf_used(&alice.keys.root(), 0));
    assert_eq!(
        pool.registry.orphaned_leaf_sighash(&alice.keys.root(), 0),
        Some(b1.sighash().unwrap())
    );

    // 3. Adversarial case A: B1' = spend(N1, leaf 0, output to Carol != Bob) — MUST be refused.
    assert_ne!(b1.sighash().unwrap(), b1_prime.sighash().unwrap());
    assert!(refused(settle_bundle(
        &b1_prime,
        &b1_prime_w,
        &out_carol,
        &mut pool.registry
    )));

    // 4. Adversarial case B: B2 = spend(N2, leaf 0, different note, same freed leaf) — MUST be refused.
    assert!(refused(settle_bundle(
        &b2,
        &b2_w,
        &out_n2,
        &mut pool.registry
    )));

    // 5. Persistence across snapshot save/reload: reloading snapshot MUST NOT wipe the guard.
    let snap = pool.registry.to_bytes();
    let mut reloaded = SettlementRegistryV3::from_bytes(&snap).unwrap();
    assert_eq!(reloaded, pool.registry);
    assert!(refused(settle_bundle(
        &b1_prime,
        &b1_prime_w,
        &out_carol,
        &mut reloaded
    )));

    // 6. Fresh leaf 1 on N1 with Carol output DOES succeed (only freed leaf 0 is pinned).
    assert!(settle_bundle(&b1_fresh_leaf, &b1_fresh_w, &out_carol, &mut reloaded).unwrap());

    // 7. Identical B1 STILL re-settles cleanly on the original rolled-back registry,
    //    and a second rollback still blocks B1'.
    assert!(settle_bundle(&b1, &b1_w, &out_bob, &mut pool.registry).unwrap());
    pool.registry.rollback_to(before_spend).unwrap();
    assert!(refused(settle_bundle(
        &b1_prime,
        &b1_prime_w,
        &out_carol,
        &mut pool.registry
    )));
}

/// Issue #483 (Settlement R2): a deposit's claimed value is spender-supplied, so settlement
/// binds it to the value the registry observed for the referenced L1 output. Through the
/// public API only, and settled directly (never through `Pool::settle`, whose watcher
/// simulation would attest whatever the bundle claims): over-claim, under-claim, and an
/// invented `i64::MAX` output are refused untouched; the honest equal-value bundle settles,
/// including as the deposit leg of a mixed spend+deposit bundle.
#[test]
fn deposit_claim_must_equal_the_observed_l1_output_value() {
    let alice = Owner::new(0x51);
    let mut registry = SettlementRegistryV3::new_with_network(NET);
    let mut tree = SparseNoteTreeV3::new();

    let deposit_bundle = |note: &NoteOpeningV3, txid: u8, vout: u32| ShieldedV3Bundle {
        version: SHIELDED_V3_VERSION,
        network: NET,
        asset_id: note.asset_id,
        anchor_root: [0u8; 32],
        inputs: Vec::new(),
        output_commitments: vec![note.commitment().unwrap()],
        public_deposit_amount: note.amount,
        public_withdraw_amount: 0,
        public_binding_context: sha256(b"adversarial-483"),
        l1_deposit_id: Some(L1DepositId {
            txid: [txid; 32],
            vout,
        }),
    };

    // The watcher saw exactly one real output: 5 coins at [0xe1; 32]:0.
    let real = L1DepositId {
        txid: [0xe1; 32],
        vout: 0,
    };
    registry.observe_l1_deposit(real, ASSET, 5 * COIN).unwrap();
    let untouched = registry.clone();

    for (label, note, txid, vout) in [
        ("over-claim 6 against observed 5", alice.note(6 * COIN, 0x91), 0xe1, 0),
        ("under-claim 4 against observed 5", alice.note(4 * COIN, 0x92), 0xe1, 0),
        (
            "invented output claiming i64::MAX",
            alice.note(MAX_SHIELDED_V3_AMOUNT, 0x93),
            0xe9,
            0,
        ),
        (
            "right amount, never-observed outpoint",
            alice.note(5 * COIN, 0x94),
            0xe1,
            1,
        ),
    ] {
        let bundle = deposit_bundle(&note, txid, vout);
        assert!(!registry.check_bundle_against_registry(&bundle), "{label}");
        assert!(
            refused(settle_bundle(&bundle, &[], &[note], &mut registry)),
            "{label}"
        );
        assert_eq!(registry, untouched, "{label}");
    }

    // Honest equal-value deposit settles through the same public entry point.
    let seed_note = alice.note(5 * COIN, 0x95);
    let honest = deposit_bundle(&seed_note, 0xe1, 0);
    assert!(settle_bundle(&honest, &[], &[seed_note.clone()], &mut registry).unwrap());
    tree.append(seed_note.commitment().unwrap()).unwrap();
    assert_eq!(registry.note_count(), 1);

    // The binding also gates the deposit leg of a mixed spend+deposit bundle: spending
    // the 5-coin note while claiming a further 2-coin deposit against an output the
    // watcher recorded at 1 coin is refused; claiming the observed 1 settles.
    let topup_id = L1DepositId {
        txid: [0xe2; 32],
        vout: 0,
    };
    registry.observe_l1_deposit(topup_id, ASSET, COIN).unwrap();
    let build_mixed = |out_amount: u64, claim: u64, blinding: u8| {
        let out = alice.note(out_amount, blinding);
        let commitment = seed_note.commitment().unwrap();
        let mut bundle = ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network: NET,
            asset_id: ASSET,
            anchor_root: tree.root(),
            inputs: vec![ShieldedV3AuthorizedInput {
                merkle_proof: tree.prove(0).unwrap(),
                nullifier: derive_nullifier_v3(&alice.prf(), &commitment, 0).unwrap(),
                owner_pq_root: alice.keys.root(),
                pq_signature: alice.keys.sign_at_leaf(0, &[9; 32]).unwrap(),
            }],
            output_commitments: vec![out.commitment().unwrap()],
            public_deposit_amount: claim,
            public_withdraw_amount: 0,
            public_binding_context: sha256(b"adversarial-483-mixed"),
            l1_deposit_id: Some(topup_id),
        };
        let sighash = bundle.sighash().unwrap();
        bundle.inputs[0].pq_signature = alice.keys.sign_at_leaf(0, &sighash).unwrap();
        (bundle, out)
    };
    let witness = [(seed_note.clone(), alice.prf())];

    let before_mixed = registry.clone();
    let (greedy, greedy_out) = build_mixed(7 * COIN, 2 * COIN, 0x96);
    assert!(refused(settle_bundle(
        &greedy,
        &witness,
        &[greedy_out],
        &mut registry
    )));
    assert_eq!(registry, before_mixed);

    let (fair, fair_out) = build_mixed(6 * COIN, COIN, 0x97);
    assert!(settle_bundle(&fair, &witness, &[fair_out], &mut registry).unwrap());
    assert_eq!(registry.note_count(), 2);
}

/// The #519 x #520 interaction (#482 leaf guard x #483 deposit-value binding): a mixed
/// spend+deposit bundle settles, a reorg rolls it back (pinning its WOTS+ leaf to its
/// sighash), and on L1 the deposit transaction is replaced by a fee-bumped transaction
/// carrying the same value to a new outpoint. The bundle sighash covers the L1 outpoint,
/// so re-settlement against the replacement outpoint has a different sighash on the
/// pinned leaf. With only the two guards it is refused and the note is stranded (this
/// test failed before the fix); with a watcher-attested replacement link the *same*
/// economic bundle (same owner, same note, same outputs, same deposit value) settles,
/// while a different bundle on the pinned leaf, a mismatched deposit claim, and the
/// retired original outpoint are all still refused.
#[test]
fn fee_bumped_deposit_replacement_resettles_after_reorg() {
    let alice = Owner::new(0x51);
    let bob = Owner::new(0x62);
    let seed_note = alice.note(5 * COIN, 0xa0);
    let mut pool = Pool::new();
    let position = pool.deposit(&seed_note);
    assert_eq!(position, 0);
    let before_spend = pool.registry.acceptance_len();

    let d1 = L1DepositId {
        txid: [0xf1; 32],
        vout: 0,
    };
    let d2 = L1DepositId {
        txid: [0xf2; 32],
        vout: 0,
    };
    let mixed = |id: L1DepositId, deposit: u64, out: &NoteOpeningV3| {
        let commitment = seed_note.commitment().unwrap();
        let mut bundle = ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network: NET,
            asset_id: ASSET,
            anchor_root: pool.tree.root(),
            inputs: vec![ShieldedV3AuthorizedInput {
                merkle_proof: pool.tree.prove(position).unwrap(),
                nullifier: derive_nullifier_v3(&alice.prf(), &commitment, position).unwrap(),
                owner_pq_root: alice.keys.root(),
                pq_signature: alice.keys.sign_at_leaf(0, &[9; 32]).unwrap(),
            }],
            output_commitments: vec![out.commitment().unwrap()],
            public_deposit_amount: deposit,
            public_withdraw_amount: 0,
            public_binding_context: sha256(b"adversarial-519x520"),
            l1_deposit_id: Some(id),
        };
        let sighash = bundle.sighash().unwrap();
        bundle.inputs[0].pq_signature = alice.keys.sign_at_leaf(0, &sighash).unwrap();
        bundle
    };
    let out_note = alice.note(6 * COIN, 0xa1);
    let bob_out = bob.note(6 * COIN, 0xa2);
    let greedy_out = alice.note(7 * COIN, 0xa3);
    // Build every candidate against the pre-spend anchor so refusals below are pinned
    // to the leaf/deposit guards, never to an unknown anchor.
    let b1 = mixed(d1, COIN, &out_note);
    let b2 = mixed(d2, COIN, &out_note);
    let different_bundle = mixed(d2, COIN, &bob_out);
    let mismatched_claim = mixed(d2, 2 * COIN, &greedy_out);
    assert_ne!(b1.sighash().unwrap(), b2.sighash().unwrap());
    let witness = [(seed_note.clone(), alice.prf())];

    // Deposit confirmed at D1 and the mixed bundle settles.
    pool.registry.observe_l1_deposit(d1, ASSET, COIN).unwrap();
    assert!(settle_bundle(&b1, &witness, &[out_note.clone()], &mut pool.registry).unwrap());

    // Reorg: the bundle is orphaned and leaf 0 is pinned to B1's sighash.
    pool.registry.rollback_to(before_spend).unwrap();
    assert_eq!(
        pool.registry.orphaned_leaf_sighash(&alice.keys.root(), 0),
        Some(b1.sighash().unwrap())
    );

    // On L1 the deposit transaction is fee-bumped: D1 is replaced by D2, same asset
    // and amount, and the watcher observes the replacement output.
    pool.registry.observe_l1_deposit(d2, ASSET, COIN).unwrap();

    // Observation alone is NOT enough: without a replacement attestation the pinned
    // leaf still refuses the re-pointed sighash, untouched. (Mutation check: deleting
    // the attestation requirement — accepting any same-value outpoint swap — or the
    // pin itself would let this settle and fail this assertion.)
    let rolled_back = pool.registry.clone();
    assert!(refused(settle_bundle(
        &b2,
        &witness,
        &[out_note.clone()],
        &mut pool.registry
    )));
    assert_eq!(pool.registry, rolled_back);

    // The watcher attests D1 -> D2. Now the retired original no longer settles, even
    // though B1 is byte-identical to the pinned bundle: its L1 transaction is gone.
    pool.registry
        .observe_l1_deposit_replacement(d1, d2)
        .unwrap();
    assert_eq!(pool.registry.l1_deposit_replacement(&d1), Some(d2));
    assert_eq!(pool.registry.l1_deposit_replacement_count(), 1);
    let attested = pool.registry.clone();
    assert!(refused(settle_bundle(
        &b1,
        &witness,
        &[out_note.clone()],
        &mut pool.registry
    )));
    assert_eq!(pool.registry, attested);

    // Attacks on a clone, so the honest flow below still has the note unspent:
    // a different bundle (output redirected to Bob) reusing the orphaned leaf is
    // refused despite the replacement link, and a bundle claiming 2 coins against
    // the 1-coin replacement output is refused by the value binding.
    let mut attack = pool.registry.clone();
    assert!(refused(settle_bundle(
        &different_bundle,
        &witness,
        &[bob_out],
        &mut attack
    )));
    assert_eq!(attack, attested);
    assert!(refused(settle_bundle(
        &mismatched_claim,
        &witness,
        &[greedy_out],
        &mut attack
    )));
    assert_eq!(attack, attested);

    // The same economic bundle re-pointed at the replacement outpoint settles. The leaf
    // pin follows the settled variant, and only the replacement outpoint is consumed.
    assert!(
        settle_bundle(&b2, &witness, &[out_note.clone()], &mut pool.registry).unwrap(),
        "fee-bumped replacement of the same deposit must re-settle after a reorg"
    );
    assert_eq!(pool.registry.note_count(), 2);
    assert!(pool.registry.is_l1_deposit_used(&d2));
    assert!(!pool.registry.is_l1_deposit_used(&d1));
    assert_eq!(
        pool.registry.orphaned_leaf_sighash(&alice.keys.root(), 0),
        Some(b2.sighash().unwrap())
    );

    // The guard survives snapshot save/reload (pin + replacement link persisted):
    // after another rollback on the reloaded registry the redirected bundle is still
    // refused on leaf 0 and B2 still re-settles.
    let snap = pool.registry.to_bytes();
    let mut reloaded = SettlementRegistryV3::from_bytes(&snap).unwrap();
    assert_eq!(reloaded, pool.registry);
    reloaded.rollback_to(before_spend).unwrap();
    assert!(refused(settle_bundle(
        &different_bundle,
        &witness,
        &[bob.note(6 * COIN, 0xa2)],
        &mut reloaded
    )));
    assert!(settle_bundle(&b2, &witness, &[out_note], &mut reloaded).unwrap());
}

/// Replacement attestations fail closed: a watcher feed cannot re-price a deposit,
/// merge two deposits into one replacement, replace a live settlement, or close a
/// cycle. Covers the deposit-only path too: after a chain d1 -> d2 -> d3, only the
/// live end (d3) funds the note.
#[test]
fn deposit_replacement_attestation_fails_closed() {
    let alice = Owner::new(0x51);
    let mut registry = SettlementRegistryV3::new_with_network(NET);
    let id = |byte: u8| L1DepositId {
        txid: [byte; 32],
        vout: 0,
    };
    let (d1, d2, d3, d4, unobserved) = (id(0xf1), id(0xf2), id(0xf3), id(0xf4), id(0xf9));
    // d3 carries a DIFFERENT amount from the others; `unobserved` was never seen.
    for (outpoint, amount) in [(d1, 5 * COIN), (d2, 5 * COIN), (d3, 2 * COIN), (d4, 5 * COIN)] {
        registry.observe_l1_deposit(outpoint, ASSET, amount).unwrap();
    }
    let note = alice.note(5 * COIN, 0xb0);
    let deposit_bundle = |outpoint: L1DepositId| ShieldedV3Bundle {
        version: SHIELDED_V3_VERSION,
        network: NET,
        asset_id: ASSET,
        anchor_root: [0u8; 32],
        inputs: Vec::new(),
        output_commitments: vec![note.commitment().unwrap()],
        public_deposit_amount: 5 * COIN,
        public_withdraw_amount: 0,
        public_binding_context: sha256(b"adversarial-519x520-deposit-only"),
        l1_deposit_id: Some(outpoint),
    };

    // A live settlement cannot have its deposit replaced out from under the journal.
    assert!(settle_bundle(&deposit_bundle(d1), &[], &[note.clone()], &mut registry).unwrap());
    assert!(registry.observe_l1_deposit_replacement(d1, d2).is_err());
    registry.rollback_to(0).unwrap();

    for (label, replaced, replacement) in [
        ("replacement carries a different amount", d1, d3),
        ("replacement never observed", d1, unobserved),
        ("replaced never observed", unobserved, d2),
        ("self-replacement", d1, d1),
    ] {
        assert!(
            registry
                .observe_l1_deposit_replacement(replaced, replacement)
                .is_err(),
            "{label}"
        );
        assert_eq!(registry.l1_deposit_replacement_count(), 0, "{label}");
    }

    registry.observe_l1_deposit_replacement(d1, d2).unwrap();
    // Idempotent re-attestation is fine; re-pointing or merging is not.
    registry.observe_l1_deposit_replacement(d1, d2).unwrap();
    assert!(registry.observe_l1_deposit_replacement(d1, d4).is_err(), "re-pointed");
    assert!(registry.observe_l1_deposit_replacement(d4, d2).is_err(), "merged target");
    // Fee-bumped twice: d2 -> d4 chains, but d4 -> d1 would close a cycle.
    registry.observe_l1_deposit_replacement(d2, d4).unwrap();
    assert!(registry.observe_l1_deposit_replacement(d4, d1).is_err(), "cycle");
    assert_eq!(registry.l1_deposit_replacement_count(), 2);

    // Only the live end of the chain funds the note; both retired outpoints refuse.
    let attested = registry.clone();
    for retired in [d1, d2] {
        assert!(refused(settle_bundle(
            &deposit_bundle(retired),
            &[],
            &[note.clone()],
            &mut registry
        )));
        assert_eq!(registry, attested);
    }
    assert!(settle_bundle(&deposit_bundle(d4), &[], &[note], &mut registry).unwrap());
    assert!(registry.is_l1_deposit_used(&d4));

    // Links persist across snapshot save/reload.
    let snap = registry.to_bytes();
    assert_eq!(SettlementRegistryV3::from_bytes(&snap).unwrap(), registry);
}
