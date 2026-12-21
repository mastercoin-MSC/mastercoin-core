//! Slice B attack suite for `mastercoin-pool-core` (POOL-CORE-SPEC §1).
//! Every test asserts the real security property, not just `is_err` where
//! a specific error or unchanged state is the point.

use mastercoin_pool_core::wal::{self, WalRecord};
use mastercoin_pool_core::{
    spend_proof_digest, unshield_proof_digest, ForceExit, NoteOutput, NoteStatus, PegIn, PoolConfig,
    PoolError, ShieldedPoolState, Spend, SpendInput, Transition, Unshield, VaultBinding,
    NEVER_ACTIVATED_BLOCK,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{CanonicalDepositKey, CanonicalOutpoint};

const ASSET: u32 = 1;
const ASSET2: u32 = 31;

fn state() -> ShieldedPoolState {
    ShieldedPoolState::new(PoolConfig::with_activation_height(0))
}

fn h32(seed: u8) -> [u8; 32] {
    sha256(&[seed])
}

fn holder_key(seed: u8) -> [u8; 33] {
    let mut pk = [0u8; 33];
    pk[0] = 0x02;
    pk[1..].copy_from_slice(&h32(seed));
    pk
}

fn deposit(seed: u8) -> CanonicalDepositKey {
    CanonicalDepositKey::BtcOutpoint(CanonicalOutpoint::new(h32(seed), 0))
}

fn peg_in(height: u32, seed: u8, asset: u32, amount: u64) -> Transition {
    Transition::PegIn(PegIn {
        height,
        deposit: deposit(seed),
        asset,
        amount,
        commitment: h32(seed.wrapping_add(100)),
        vault: None,
    })
}

fn binding(vault_seed: u8, holder_seed: u8, cltv: u32, denomination: u64) -> VaultBinding {
    VaultBinding {
        vault: CanonicalOutpoint::new(h32(vault_seed), 1),
        holder_pubkey: holder_key(holder_seed),
        cltv_height: cltv,
        denomination,
    }
}

/// Peg in one vault-bound note; returns (note_index, binding).
fn peg_in_bound(st: &mut ShieldedPoolState, height: u32, seed: u8, amount: u64, cltv: u32) -> (u64, VaultBinding) {
    let b = binding(seed, seed.wrapping_add(7), cltv, amount);
    let r = st
        .apply_transition(Transition::PegIn(PegIn {
            height,
            deposit: deposit(seed),
            asset: ASSET,
            amount,
            commitment: h32(seed.wrapping_add(100)),
            vault: Some(b),
        }))
        .unwrap();
    (r.minted[0], b)
}

fn spend_tx(height: u32, inputs: Vec<SpendInput>, outputs: Vec<NoteOutput>, link: [u8; 32]) -> Transition {
    let proof = spend_proof_digest(&inputs, &outputs, &link);
    Transition::Spend(Spend { height, inputs, outputs, link_token: link, proof })
}

fn simple_spend(height: u32, note: u64, nullifier_seed: u8, out_seed: u8, asset: u32, amount: u64) -> Transition {
    spend_tx(
        height,
        vec![SpendInput { note_index: note, nullifier: h32(nullifier_seed) }],
        vec![NoteOutput { commitment: h32(out_seed), asset, amount }],
        h32(0xF0),
    )
}

fn exit_tx(height: u32, note: u64, b: &VaultBinding, amount: u64) -> ForceExit {
    ForceExit {
        height,
        note_index: note,
        nullifier: h32(0xE0),
        vault: b.vault,
        holder_pubkey: b.holder_pubkey,
        vault_spent: true,
        amount,
        destination: [0x11; 20],
    }
}

fn unshield_tx(height: u32, note: u64, nullifier_seed: u8, asset: u32, amount: u64) -> Transition {
    let mut u = Unshield {
        height,
        inputs: vec![SpendInput { note_index: note, nullifier: h32(nullifier_seed) }],
        asset,
        amount,
        destination: [0x22; 20],
        link_token: h32(0xF1),
        proof: [0u8; 32],
    };
    u.proof = unshield_proof_digest(&u);
    Transition::Unshield(u)
}

fn tmp_wal(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "mcpc_wal_{}_{}_{}.bin",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

// --- activation ------------------------------------------------------------

#[test]
fn activation_parked_inert_by_default() {
    assert_eq!(PoolConfig::default().activation_height, NEVER_ACTIVATED_BLOCK);
    let mut st = ShieldedPoolState::new(PoolConfig::default());
    let err = st.apply_transition(peg_in(900_000, 1, ASSET, 100)).unwrap_err();
    assert_eq!(err, PoolError::NotActivated);
    assert_eq!(st.note_count(), 0);
    assert_eq!(st.reserve(ASSET), 0);
}

// --- peg-in / deposits -----------------------------------------------------

#[test]
fn peg_in_credits_reserve_and_mints() {
    let mut st = state();
    let r = st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    assert_eq!(r.minted, vec![0]);
    assert_eq!(st.reserve(ASSET), 100);
    assert_eq!(st.note(0).unwrap().status, NoteStatus::Active);
}

#[test]
fn deposit_replay_refused_and_domain_tags_do_not_alias() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    // Same deposit key, fresh commitment: still a replay.
    let mut t = peg_in(11, 1, ASSET, 100);
    if let Transition::PegIn(p) = &mut t {
        p.commitment = h32(55);
    }
    assert_eq!(st.apply_transition(t).unwrap_err(), PoolError::DuplicateDeposit);
    assert_eq!(st.reserve(ASSET), 100);

    // Same txid under the OmniTx domain is a DIFFERENT binary key.
    let omni = Transition::PegIn(PegIn {
        height: 12,
        deposit: CanonicalDepositKey::OmniTx(h32(1)),
        asset: ASSET,
        amount: 5,
        commitment: h32(56),
        vault: None,
    });
    st.apply_transition(omni).unwrap();
    assert_eq!(st.reserve(ASSET), 105);
}

#[test]
fn noncanonical_deposit_strings_refused_at_parse_boundary() {
    // Uppercase hex and leading-zero vouts must never enter a replay set.
    assert!(CanonicalDepositKey::omni_tx_from_hex(&"AB".repeat(32)).is_err());
    assert!(CanonicalDepositKey::btc_outpoint_from_str(&format!("{}:00", "ab".repeat(32))).is_err());
    assert!(CanonicalDepositKey::btc_outpoint_from_str(&format!("{}:0", "ab".repeat(32))).is_ok());
}

#[test]
fn duplicate_commitment_zero_amount_zero_commitment_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    let mut dup = peg_in(11, 2, ASSET, 100);
    if let Transition::PegIn(p) = &mut dup {
        p.commitment = h32(101);
    }
    assert_eq!(st.apply_transition(dup).unwrap_err(), PoolError::DuplicateCommitment);

    let zero_amt = peg_in(11, 2, ASSET, 0);
    assert_eq!(st.apply_transition(zero_amt).unwrap_err(), PoolError::ZeroAmount);

    let mut zero_com = peg_in(11, 2, ASSET, 10);
    if let Transition::PegIn(p) = &mut zero_com {
        p.commitment = [0u8; 32];
    }
    assert_eq!(st.apply_transition(zero_com).unwrap_err(), PoolError::ZeroCommitment);
}

#[test]
fn binding_amount_mismatch_and_vault_reuse_refused() {
    let mut st = state();
    let bad = Transition::PegIn(PegIn {
        height: 10,
        deposit: deposit(1),
        asset: ASSET,
        amount: 100,
        commitment: h32(101),
        vault: Some(binding(1, 8, 20, 99)),
    });
    assert_eq!(st.apply_transition(bad).unwrap_err(), PoolError::AmountMismatch);

    let (_n, b) = peg_in_bound(&mut st, 10, 1, 100, 20);
    let reuse = Transition::PegIn(PegIn {
        height: 11,
        deposit: deposit(2),
        asset: ASSET,
        amount: 100,
        commitment: h32(102),
        vault: Some(b),
    });
    assert_eq!(st.apply_transition(reuse).unwrap_err(), PoolError::VaultMismatch);
}

// --- spends: one store, unlinkability, conservation -----------------------

#[test]
fn double_spend_same_nullifier_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    st.apply_transition(simple_spend(11, 0, 0xA0, 0xB0, ASSET, 100)).unwrap();
    let err = st.apply_transition(simple_spend(12, 0, 0xA0, 0xB1, ASSET, 100)).unwrap_err();
    assert!(matches!(err, PoolError::AlreadySpent | PoolError::NoteNotActive), "{err:?}");
}

#[test]
fn spend_nullifier_blocks_force_exit_one_store() {
    // Note 1 is force-exited presenting the nullifier a pool spend of
    // note 0 already burned: the ONE store must refuse it.
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    let (n1, b) = peg_in_bound(&mut st, 10, 2, 50, 10);
    st.apply_transition(simple_spend(11, 0, 0xA0, 0xB0, ASSET, 100)).unwrap();
    let mut f = exit_tx(12, n1, &b, 50);
    f.nullifier = h32(0xA0);
    assert_eq!(st.apply_transition(Transition::ForceExit(f)).unwrap_err(), PoolError::AlreadySpent);
    assert_eq!(st.note(n1).unwrap().status, NoteStatus::Active);
    assert_eq!(st.reserve(ASSET), 150);
}

#[test]
fn force_exit_nullifier_blocks_pool_spend_one_store() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    let (n1, b) = peg_in_bound(&mut st, 10, 2, 50, 10);
    st.apply_transition(Transition::ForceExit(exit_tx(11, n1, &b, 50))).unwrap();
    assert!(st.is_spent_nullifier(&h32(0xE0)));
    assert!(st.is_note_exit_spent(n1));
    assert_eq!(st.spend_store().len(), 2, "both keys in the ONE store");
    let bad = spend_tx(
        12,
        vec![SpendInput { note_index: 0, nullifier: h32(0xE0) }],
        vec![NoteOutput { commitment: h32(0xB9), asset: ASSET, amount: 100 }],
        h32(0xF0),
    );
    assert_eq!(st.apply_transition(bad).unwrap_err(), PoolError::AlreadySpent);
}

#[test]
fn exited_note_cannot_be_spent_or_reexited() {
    let mut st = state();
    let (n, b) = peg_in_bound(&mut st, 10, 1, 100, 10);
    st.apply_transition(Transition::ForceExit(exit_tx(11, n, &b, 100))).unwrap();
    let mut again = exit_tx(12, n, &b, 100);
    again.nullifier = h32(0xE1); // fresh nullifier, same note: per-note key bites
    let err = st.apply_transition(Transition::ForceExit(again)).unwrap_err();
    assert!(matches!(err, PoolError::AlreadySpent | PoolError::NoteNotActive), "{err:?}");
    let err2 = st.apply_transition(simple_spend(12, n, 0xA5, 0xB5, ASSET, 100)).unwrap_err();
    assert!(matches!(err2, PoolError::AlreadySpent | PoolError::NoteNotActive), "{err2:?}");
    assert_eq!(st.reserve(ASSET), 0);
}

#[test]
fn zero_link_token_and_h_key_image_link_token_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    let inputs = vec![SpendInput { note_index: 0, nullifier: h32(0xA0) }];
    let outputs = vec![NoteOutput { commitment: h32(0xB0), asset: ASSET, amount: 100 }];

    let zero = spend_tx(11, inputs.clone(), outputs.clone(), [0u8; 32]);
    assert_eq!(st.apply_transition(zero).unwrap_err(), PoolError::ZeroLinkToken);

    let leak = spend_tx(11, inputs, outputs, sha256(&h32(0xA0)));
    assert_eq!(st.apply_transition(leak).unwrap_err(), PoolError::LinkTokenLeaksKeyImage);
    assert_eq!(st.note(0).unwrap().status, NoteStatus::Active);
    assert!(st.spend_store().is_empty());
}

#[test]
fn inflation_forged_proof_and_shape_attacks_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    st.apply_transition(peg_in(10, 2, ASSET2, 100)).unwrap();
    let inputs = vec![SpendInput { note_index: 0, nullifier: h32(0xA0) }];

    // Inflation: proof honestly recomputed over the inflated outputs.
    let inflated = spend_tx(11, inputs.clone(), vec![NoteOutput { commitment: h32(0xB0), asset: ASSET, amount: 101 }], h32(0xF0));
    assert_eq!(st.apply_transition(inflated).unwrap_err(), PoolError::ValueImbalance);

    // Forged proof: digest computed over different outputs.
    let good_out = vec![NoteOutput { commitment: h32(0xB0), asset: ASSET, amount: 100 }];
    let mut forged = Spend { height: 11, inputs: inputs.clone(), outputs: good_out.clone(), link_token: h32(0xF0), proof: [7u8; 32] };
    forged.proof = spend_proof_digest(&forged.inputs, &[NoteOutput { commitment: h32(0xB1), asset: ASSET, amount: 100 }], &forged.link_token);
    assert_eq!(st.apply_transition(Transition::Spend(forged)).unwrap_err(), PoolError::BadProof);

    // Empty spend, unknown note, duplicate nullifier in one tx, mixed assets.
    assert_eq!(
        st.apply_transition(spend_tx(11, vec![], good_out.clone(), h32(0xF0))).unwrap_err(),
        PoolError::EmptySpend
    );
    assert_eq!(
        st.apply_transition(simple_spend(11, 99, 0xA0, 0xB0, ASSET, 100)).unwrap_err(),
        PoolError::UnknownNote
    );
    let dup_inputs = vec![
        SpendInput { note_index: 0, nullifier: h32(0xA0) },
        SpendInput { note_index: 1, nullifier: h32(0xA0) },
    ];
    assert_eq!(
        st.apply_transition(spend_tx(11, dup_inputs, good_out.clone(), h32(0xF0))).unwrap_err(),
        PoolError::DuplicateNullifierInTx
    );
    let dup_note = vec![
        SpendInput { note_index: 0, nullifier: h32(0xA0) },
        SpendInput { note_index: 0, nullifier: h32(0xA1) },
    ];
    assert_eq!(
        st.apply_transition(spend_tx(11, dup_note, good_out.clone(), h32(0xF0))).unwrap_err(),
        PoolError::DuplicateInputNote
    );
    let mixed = vec![
        SpendInput { note_index: 0, nullifier: h32(0xA0) },
        SpendInput { note_index: 1, nullifier: h32(0xA1) },
    ];
    assert_eq!(
        st.apply_transition(spend_tx(11, mixed, vec![NoteOutput { commitment: h32(0xB7), asset: ASSET, amount: 200 }], h32(0xF0))).unwrap_err(),
        PoolError::MixedAssets
    );
    assert_eq!(st.note(0).unwrap().status, NoteStatus::Active);
}

// --- force-exit: holder-only vault ------------------------------------------

#[test]
fn bare_nullifier_publication_burns_nothing() {
    let mut st = state();
    let (n, b) = peg_in_bound(&mut st, 10, 1, 100, 10);
    let mut f = exit_tx(11, n, &b, 100);
    f.vault_spent = false; // non-holder griefing: nullifier alone
    assert_eq!(st.apply_transition(Transition::ForceExit(f)).unwrap_err(), PoolError::VaultNotSpent);
    assert_eq!(st.note(n).unwrap().status, NoteStatus::Active);
    assert!(st.spend_store().is_empty());
    assert_eq!(st.reserve(ASSET), 100);
}

#[test]
fn force_exit_holder_only_wrong_vault_cltv_partial_refused() {
    let mut st = state();
    let (n, b) = peg_in_bound(&mut st, 10, 1, 100, 20);

    // An operator/other-party key is not the bound holder key.
    let mut f = exit_tx(21, n, &b, 100);
    f.holder_pubkey = holder_key(0x99);
    assert_eq!(st.apply_transition(Transition::ForceExit(f)).unwrap_err(), PoolError::HolderMismatch);

    // Structurally bad holder keys never reach the binding check.
    let mut f = exit_tx(21, n, &b, 100);
    f.holder_pubkey[0] = 0x04;
    assert_eq!(st.apply_transition(Transition::ForceExit(f)).unwrap_err(), PoolError::BadHolderKey);
    let mut f = exit_tx(21, n, &b, 100);
    f.holder_pubkey = [0u8; 33];
    f.holder_pubkey[0] = 0x02;
    assert_eq!(st.apply_transition(Transition::ForceExit(f)).unwrap_err(), PoolError::BadHolderKey);

    // Wrong vault outpoint.
    let mut f = exit_tx(21, n, &b, 100);
    f.vault = CanonicalOutpoint::new(h32(77), 0);
    assert_eq!(st.apply_transition(Transition::ForceExit(f)).unwrap_err(), PoolError::VaultMismatch);

    // Before the CLTV height.
    assert_eq!(
        st.apply_transition(Transition::ForceExit(exit_tx(19, n, &b, 100))).unwrap_err(),
        PoolError::ExitTooEarly
    );

    // Whole-note exits only.
    assert_eq!(
        st.apply_transition(Transition::ForceExit(exit_tx(21, n, &b, 99))).unwrap_err(),
        PoolError::AmountMismatch
    );

    // At CLTV with the bound holder key and vault evidence: succeeds.
    st.apply_transition(Transition::ForceExit(exit_tx(21, n, &b, 100))).unwrap();
    assert_eq!(st.reserve(ASSET), 0);
}

#[test]
fn force_exit_without_binding_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    let b = binding(1, 8, 10, 100);
    assert_eq!(
        st.apply_transition(Transition::ForceExit(exit_tx(11, 0, &b, 100))).unwrap_err(),
        PoolError::NoBinding
    );
}

// --- unshield / reserves / halt ----------------------------------------------

#[test]
fn unshield_debits_reserve_once_and_insufficient_reserve_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    st.apply_transition(peg_in(10, 2, ASSET, 100)).unwrap();
    st.apply_transition(unshield_tx(11, 0, 0xA0, ASSET, 100)).unwrap();
    assert_eq!(st.reserve(ASSET), 100);
    // Same nullifier again against the other note: one store refuses.
    assert_eq!(
        st.apply_transition(unshield_tx(12, 1, 0xA0, ASSET, 100)).unwrap_err(),
        PoolError::AlreadySpent
    );
    // Drain the tracked reserve out from under the note: debit refused.
    st.debug_set_reserve(ASSET, 0);
    assert_eq!(
        st.apply_transition(unshield_tx(12, 1, 0xA1, ASSET, 100)).unwrap_err(),
        PoolError::InsufficientReserve
    );
    // A never-pegged asset is untracked.
    assert!(!st.tracks_asset(999));
    assert_eq!(st.reserve(999), 0);
}

#[test]
fn halted_pool_refuses_peg_ins_and_spends() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    st.apply_transition(Transition::Halt { height: 11 }).unwrap();
    assert!(st.halted());
    assert_eq!(st.apply_transition(peg_in(12, 2, ASSET, 5)).unwrap_err(), PoolError::Halted);
    assert_eq!(
        st.apply_transition(simple_spend(12, 0, 0xA0, 0xB0, ASSET, 100)).unwrap_err(),
        PoolError::Halted
    );
}

#[test]
fn non_monotonic_height_and_future_unwind_refused() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    assert_eq!(st.apply_transition(peg_in(9, 2, ASSET, 5)).unwrap_err(), PoolError::NonMonotonicHeight);
    assert_eq!(
        st.apply_transition(Transition::Unwind { to_height: 11 }).unwrap_err(),
        PoolError::NonMonotonicHeight
    );
}

// --- reorg unwind -------------------------------------------------------------

#[test]
fn reorg_unwind_releases_deposit_and_remint_succeeds() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    st.apply_transition(Transition::Unwind { to_height: 9 }).unwrap();
    assert_eq!(st.reserve(ASSET), 0);
    assert_eq!(st.note(0).unwrap().status, NoteStatus::Reverted);
    // The re-confirmed deposit re-mints cleanly: no permanent tombstone.
    let mut again = peg_in(10, 1, ASSET, 100);
    if let Transition::PegIn(p) = &mut again {
        p.commitment = h32(60);
    }
    let r = st.apply_transition(again).unwrap();
    assert_eq!(r.minted, vec![1], "note indices are never reused");
    assert_eq!(st.reserve(ASSET), 100);
    assert_eq!(st.note(1).unwrap().status, NoteStatus::Active);
}

#[test]
fn unwind_restores_spent_note_nullifier_and_binding() {
    let mut st = state();
    let (n, b) = peg_in_bound(&mut st, 10, 1, 100, 20);
    st.apply_transition(simple_spend(11, n, 0xA0, 0xB0, ASSET, 100)).unwrap();
    assert!(st.is_spent_nullifier(&h32(0xA0)));
    st.apply_transition(Transition::Unwind { to_height: 10 }).unwrap();
    assert_eq!(st.note(n).unwrap().status, NoteStatus::Active);
    assert!(!st.is_spent_nullifier(&h32(0xA0)));
    assert_eq!(st.note(1).unwrap().status, NoteStatus::Reverted);
    assert!(st.binding(n).is_some());
    // The restored note can exit through its intact binding.
    st.apply_transition(Transition::ForceExit(exit_tx(21, n, &b, 100))).unwrap();
}

#[test]
fn unwind_of_peg_in_removes_binding_and_exit_then_refused() {
    let mut st = state();
    let (n, b) = peg_in_bound(&mut st, 10, 1, 100, 10);
    st.apply_transition(Transition::Unwind { to_height: 9 }).unwrap();
    assert!(st.binding(n).is_none());
    let err = st.apply_transition(Transition::ForceExit(exit_tx(11, n, &b, 100))).unwrap_err();
    assert!(matches!(err, PoolError::NoteNotActive | PoolError::NoBinding), "{err:?}");
}

#[test]
fn reserve_rollback_failure_halts_and_unwind_refused_whole() {
    let mut st = state();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    st.debug_set_reserve(ASSET, 50); // reserve no longer covers the inverse
    let err = st.apply_transition(Transition::Unwind { to_height: 9 }).unwrap_err();
    assert!(matches!(err, PoolError::RollbackFailed(_)), "{err:?}");
    assert!(st.halted(), "reserve rollback failure must halt the pool");
    // Refused whole: no partial rollback happened.
    assert_eq!(st.last_height(), 10);
    assert_eq!(st.note(0).unwrap().status, NoteStatus::Active);
    // And the halted pool refuses new peg-ins.
    assert_eq!(st.apply_transition(peg_in(11, 2, ASSET, 5)).unwrap_err(), PoolError::Halted);
}

// --- WAL: one enum, strict decode, refuse corrupt startup --------------------

#[test]
fn wal_record_tags_unique_and_round_trip() {
    let b = binding(1, 8, 20, 100);
    let records = vec![
        WalRecord::PegIn(PegIn { height: 10, deposit: deposit(1), asset: ASSET, amount: 100, commitment: h32(101), vault: Some(b) }),
        WalRecord::Spend(Spend {
            height: 11,
            inputs: vec![SpendInput { note_index: 0, nullifier: h32(0xA0) }],
            outputs: vec![NoteOutput { commitment: h32(0xB0), asset: ASSET, amount: 100 }],
            link_token: h32(0xF0),
            proof: h32(0xF2),
        }),
        WalRecord::ForceExit(exit_tx(21, 0, &b, 100)),
        WalRecord::Unshield(Unshield {
            height: 12,
            inputs: vec![SpendInput { note_index: 1, nullifier: h32(0xA1) }],
            asset: ASSET,
            amount: 100,
            destination: [0x22; 20],
            link_token: h32(0xF1),
            proof: h32(0xF3),
        }),
        WalRecord::Unwind { to_height: 9 },
        WalRecord::Halt { height: 30 },
    ];
    let mut tags = std::collections::BTreeSet::new();
    for r in &records {
        assert!(tags.insert(r.tag()), "WAL tag reused: {:#04x}", r.tag());
        let dec = WalRecord::decode(&r.encode()).unwrap();
        assert_eq!(&dec, r);
    }
    assert_eq!(tags.len(), 6);

    // OmniTx deposit domain also round-trips.
    let omni = WalRecord::PegIn(PegIn {
        height: 10,
        deposit: CanonicalDepositKey::OmniTx(h32(3)),
        asset: ASSET,
        amount: 1,
        commitment: h32(103),
        vault: None,
    });
    assert_eq!(WalRecord::decode(&omni.encode()).unwrap(), omni);
}

#[test]
fn wal_decode_rejects_unknown_tag_trailing_and_bad_bool() {
    assert!(matches!(WalRecord::decode(&[0x7F, 0, 0, 0, 0]), Err(PoolError::CorruptWal(_))));

    let good = WalRecord::Halt { height: 5 }.encode();
    let mut trailing = good.clone();
    trailing.push(0x00);
    assert!(matches!(WalRecord::decode(&trailing), Err(PoolError::CorruptWal(_))));
    assert!(matches!(WalRecord::decode(&good[..good.len() - 1]), Err(PoolError::CorruptWal(_))));

    // Non-canonical bool (0x02) in the PegIn vault flag position.
    let mut bad = WalRecord::PegIn(PegIn {
        height: 10,
        deposit: deposit(1),
        asset: ASSET,
        amount: 1,
        commitment: h32(101),
        vault: None,
    })
    .encode();
    *bad.last_mut().unwrap() = 0x02;
    assert!(matches!(WalRecord::decode(&bad), Err(PoolError::CorruptWal(_))));

    // Input-count cap is enforced on decode (no OOM from a hostile count).
    let mut huge = WalRecord::Spend(Spend {
        height: 1,
        inputs: vec![SpendInput { note_index: 0, nullifier: h32(1) }],
        outputs: vec![],
        link_token: h32(2),
        proof: h32(3),
    })
    .encode();
    huge[5..9].copy_from_slice(&u32::MAX.to_be_bytes()); // inputs count field
    assert!(matches!(WalRecord::decode(&huge), Err(PoolError::CorruptWal(_))));
}

#[test]
fn wal_replay_reproduces_state_root_exactly() {
    let path = tmp_wal("replay");
    let _ = std::fs::remove_file(&path);
    let cfg = PoolConfig::with_activation_height(0);
    let mut st = ShieldedPoolState::with_wal(cfg.clone(), path.clone()).unwrap();
    let (n, b) = peg_in_bound(&mut st, 10, 1, 100, 20);
    st.apply_transition(peg_in(10, 2, ASSET, 50)).unwrap();
    st.apply_transition(simple_spend(11, 1, 0xA0, 0xB0, ASSET, 50)).unwrap();
    st.apply_transition(Transition::ForceExit(exit_tx(21, n, &b, 100))).unwrap();
    let root = st.state_root();
    drop(st);

    let replayed = ShieldedPoolState::replay_from_wal(cfg, &path).unwrap();
    assert_eq!(replayed.state_root(), root);
    assert_eq!(replayed.reserve(ASSET), 50);
    assert!(replayed.is_note_exit_spent(n));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wal_torn_tail_and_checksum_corruption_refuse_startup_without_truncation() {
    let cfg = PoolConfig::with_activation_height(0);

    // Torn tail: partial frame appended after valid records.
    let path = tmp_wal("torn");
    let _ = std::fs::remove_file(&path);
    let mut st = ShieldedPoolState::with_wal(cfg.clone(), path.clone()).unwrap();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    drop(st);
    let good_len = std::fs::metadata(&path).unwrap().len();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&wal::WAL_MAGIC).unwrap();
        f.write_all(&500u32.to_be_bytes()).unwrap();
        f.write_all(b"partial").unwrap();
    }
    let err = ShieldedPoolState::replay_from_wal(cfg.clone(), &path).unwrap_err();
    assert!(matches!(err, PoolError::CorruptWal(_)), "{err:?}");
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        good_len + 4 + 4 + 7,
        "startup must never silently truncate the WAL"
    );

    // Checksum corruption in a committed frame.
    let path2 = tmp_wal("cksum");
    let _ = std::fs::remove_file(&path2);
    let mut st = ShieldedPoolState::with_wal(cfg.clone(), path2.clone()).unwrap();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    drop(st);
    let mut raw = std::fs::read(&path2).unwrap();
    raw[12] ^= 0xFF; // inside payload
    std::fs::write(&path2, &raw).unwrap();
    let err = ShieldedPoolState::replay_from_wal(cfg.clone(), &path2).unwrap_err();
    assert!(matches!(err, PoolError::CorruptWal(_)), "{err:?}");

    // Missing WAL file: refuse, never invent an empty pool.
    let missing = tmp_wal("missing");
    let _ = std::fs::remove_file(&missing);
    assert!(ShieldedPoolState::replay_from_wal(cfg, &missing).is_err());

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&path2);
}

#[test]
fn failed_transition_changes_nothing_and_writes_no_wal() {
    let path = tmp_wal("atomic");
    let _ = std::fs::remove_file(&path);
    let cfg = PoolConfig::with_activation_height(0);
    let mut st = ShieldedPoolState::with_wal(cfg, path.clone()).unwrap();
    st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
    let root = st.state_root();
    let wal_len = std::fs::metadata(&path).unwrap().len();

    let inflated = spend_tx(
        11,
        vec![SpendInput { note_index: 0, nullifier: h32(0xA0) }],
        vec![NoteOutput { commitment: h32(0xB0), asset: ASSET, amount: 10_000 }],
        h32(0xF0),
    );
    assert!(st.apply_transition(inflated).is_err());
    assert_eq!(st.state_root(), root);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), wal_len);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn state_root_deterministic_and_spend_changes_it() {
    let run = || {
        let mut st = state();
        st.apply_transition(peg_in(10, 1, ASSET, 100)).unwrap();
        st
    };
    let (mut a, b) = (run(), run());
    assert_eq!(a.state_root(), b.state_root());
    let before = a.state_root();
    a.apply_transition(simple_spend(11, 0, 0xA0, 0xB0, ASSET, 100)).unwrap();
    assert_ne!(a.state_root(), before);
}
