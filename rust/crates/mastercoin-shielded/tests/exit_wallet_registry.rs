//! Exit-wallet endpoint attack tests (#306 production wiring,
//! stacked on the canonical `SpentRegistry` slices 1-3).
//!
//! `exit_wallet::submit_force_exit` is the holder-facing endpoint
//! that submits a confirmed force-exit THROUGH the pool's canonical
//! `SpentRegistry` (`ShieldedPoolState::import_confirmed_l1_exit`),
//! never through `ExitLedger` alone. These tests drive it against a
//! real in-process pool with a vault-bound note (the same fixture
//! shape as `tests/canonical_spent_registry.rs`) plus a real
//! wallet-built signed exit (the `tests/exit_wallet.rs` fixture
//! shape), and pin the three refusals the endpoint must make:
//!
//! - an exit for an already-spent note (spent by an earlier L1 exit
//!   import) is refused and moves no state;
//! - an exit for an in-pool-spent note (a real `submit_transfer_m2`
//!   landed first) is refused, and the refusal writes NOTHING to the
//!   exit ledger either — the canonical registry, not a separate
//!   ledger, decided;
//! - a double-exit attempt (the same signed bytes + evidence
//!   submitted twice through the endpoint) is refused the second
//!   time, with the pool state root unchanged.
//!
//! The happy path additionally proves the submitted exit lands in
//! the canonical registry itself: after one successful submission
//! the note's lineage is `Spent { L1Exit }` there and a later
//! in-pool spend of the same note is refused by the pool.
//!
//! Mutation check (security rule B.12): replacing the endpoint's
//! pool import with a direct `ExitLedger::import_confirmed_exit`
//! (the separate-ledger shape) makes the in-pool-spent test fail —
//! the ledger alone knows nothing of the pool spend and would
//! accept the exit. Deleting the endpoint's evidence/position
//! pinning makes the mismatched-evidence test fail.

use mastercoin_shielded::exit_wallet::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::pool_server::{
    key_image_link_token, LineageState, ShieldedPoolState, SpentHow,
};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::triptych::compute_triptych_nullifier;
use mastercoin_tx::SecretKey;
use mastercoin_wire::address::Address;
use mastercoin_wire::Network;

const POOL_ID: [u8; 32] = [0x30u8; 32];
const ASSET: u32 = 3;
const FUNDING_HEIGHT: u32 = 800_000;
const EXIT_HEIGHT: u32 = 850_000;
const DENOMINATION_SATS: u64 = 100_000;

fn holder_secret() -> [u8; 32] {
    sha256(b"exit-wallet-registry test holder secret (regtest only)")
}
fn pubkey_of(secret: &[u8; 32]) -> [u8; 33] {
    SecretKey::from_bytes(*secret, Network::Regtest)
        .unwrap()
        .compressed_pubkey()
}
fn holder_pubkey() -> [u8; 33] {
    pubkey_of(&holder_secret())
}
fn payout_address() -> Address {
    Address::p2wpkh_from_pubkey(
        &pubkey_of(&sha256(b"exit-wallet-registry payout secret")),
        Network::Regtest,
    )
}
fn anchor_address() -> Address {
    Address::p2wpkh_from_pubkey(
        &pubkey_of(&sha256(b"exit-wallet-registry anchor secret")),
        Network::Regtest,
    )
}

struct Bound {
    pool: ShieldedPoolState,
    /// (blinding, note_sk) per pegged note.
    meta: Vec<(Scalar, Scalar)>,
    note_commitment: [u8; 33],
    binding: BindingRegistry,
    ledger: ExitLedger,
    position: ExitPosition,
    vault: Outpoint,
    pair_nullifier: [u8; 32],
    signed_raw: Vec<u8>,
}

/// Pool with 4 pegged notes; note 0 is vault-bound, registered in
/// the canonical registry, and carries a wallet-built signed exit.
fn bound_fixture() -> Bound {
    let mut pool = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, None).unwrap();
    let mut meta = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..4u64 {
        let blind = Scalar::from_u64((i + 1) * 97 + 13);
        let sk = Scalar::from_u64((i + 1) * 131 + 29);
        let c = pedersen_commit_asset(100, blind, ASSET).to_bytes();
        let p = mul_g_ct(sk).to_bytes();
        pool.peg_in(c, p, vec![0xAA; 16]).unwrap();
        meta.push((blind, sk));
        commitments.push(c);
    }
    let note_commitment = commitments[0];
    let vault = Outpoint {
        tx_hash: sha256(b"exit-wallet-registry vault"),
        vout: 1,
    };

    // Binding + canonical-registry lineage for note 0 (peg-in bind).
    let mut binding = BindingRegistry::new(0);
    binding.bind(&note_commitment, &vault, DENOMINATION_SATS).unwrap();
    let token = key_image_link_token(&compute_triptych_nullifier(meta[0].1).to_bytes());
    pool.register_bound_note(&note_commitment, token).unwrap();

    // Holder exit package for exactly that (note, vault) pair.
    let preimage = sha256(b"exit-wallet-registry package");
    let vault_descriptor = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        DENOMINATION_SATS,
        holder_pubkey(),
        [
            synthetic_pubkey(b"op1"),
            synthetic_pubkey(b"op2"),
            synthetic_pubkey(b"op3"),
        ],
        FUNDING_HEIGHT,
        sha256(&preimage),
    )
    .unwrap();
    let pair_nullifier = derive_nullifier(&note_commitment, &vault);
    let pkg = ExitPackage::new(vault, vault_descriptor, preimage, pair_nullifier, note_commitment)
        .unwrap();
    let position = ExitPosition::new(pkg, payout_address(), anchor_address()).unwrap();

    // The wallet's signed exit against the live vault UTXO.
    let vault_state = VaultUtxoState {
        outpoint: vault,
        value_sats: DENOMINATION_SATS,
        script_pubkey: position.package.vault.script_pubkey().unwrap(),
        spent: false,
    };
    let signed = build_signed_exit(
        &position,
        &vault_state,
        &holder_secret(),
        2,
        position.package.vault.cltv_height(),
    )
    .unwrap();

    Bound {
        pool,
        meta,
        note_commitment,
        binding,
        ledger: ExitLedger::new(),
        position,
        vault,
        pair_nullifier,
        signed_raw: signed.raw,
    }
}

fn evidence(b: &Bound) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&b.pair_nullifier);
    ConfirmedExitEvidence::from_l1_observation(b.vault, payload).unwrap()
}

/// A valid M2 transfer spending the bound note 0 in-pool.
fn in_pool_spend_bytes(b: &Bound) -> Vec<u8> {
    let ring_pts = b.pool.ring_points().unwrap();
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        POOL_ID,
        &[ASSET],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: 100,
            asset_id: ASSET,
            blinding: b.meta[0].0,
            note_sk: b.meta[0].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id: ASSET,
            note_pk: mul_g_ct(Scalar::from_u64(9001)).to_bytes(),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    tx.serialize()
}

fn submit(b: &mut Bound) -> ExitWalletResult<SubmittedForceExit> {
    let ev = evidence(b);
    submit_force_exit(
        &mut b.pool,
        &mut b.ledger,
        &b.binding,
        &b.position,
        &b.signed_raw,
        &ev,
        EXIT_HEIGHT,
    )
}

/// Happy path: one wallet submission lands in the canonical
/// registry, after which the pool itself refuses the note in-pool.
#[test]
fn wallet_submitted_exit_lands_in_canonical_registry() {
    let mut b = bound_fixture();
    let spend = in_pool_spend_bytes(&b);

    let receipt = submit(&mut b).expect("first wallet exit submission must succeed");
    assert_eq!(receipt.note_commitment, b.note_commitment);
    assert_eq!(receipt.nullifier, b.pair_nullifier);
    assert_eq!(receipt.confirmed_height, EXIT_HEIGHT);
    assert!(receipt.payout_sats >= MIN_PAYOUT_SATS);

    // The spent fact is in the CANONICAL registry (and mirrored in
    // the ledger audit record by the pool import, not by us).
    assert_eq!(
        b.pool.spent_registry.lineage(&b.note_commitment).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT }
    );
    assert!(b.pool.spent_registry.is_note_spent(&b.note_commitment));
    assert!(b.pool.spent_registry.is_pair_nullifier_spent(&b.pair_nullifier));
    assert!(b.ledger.is_note_spent(&b.note_commitment));

    // ...so the pool spend path refuses the exited note.
    let root = b.pool.state_root();
    let err = b
        .pool
        .submit_transfer_m2(&spend)
        .expect_err("exited note must not spend in-pool");
    assert!(err.contains("already spent"), "got: {err}");
    assert_eq!(b.pool.state_root(), root);
}

/// ATTACK 1: the note already spent by an earlier (operator-side)
/// L1 exit import; the wallet endpoint must refuse a second exit
/// for it and move no state.
#[test]
fn exit_for_already_spent_note_refused() {
    let mut b = bound_fixture();
    let ev = evidence(&b);
    assert_eq!(
        b.pool
            .import_confirmed_l1_exit(&mut b.ledger, &b.binding, Some(&ev), EXIT_HEIGHT),
        Ok(true)
    );
    let root = b.pool.state_root();

    let err = submit(&mut b).expect_err("ATTACK SUCCEEDED: second exit for a spent note");
    match &err {
        ExitWalletError::RegistryRefusal(msg) => {
            assert!(msg.contains("already spent"), "got: {msg}")
        }
        ExitWalletError::ForceExit(ForceExitError::DoubleClaim) => {}
        other => panic!("expected a spent refusal, got: {other:?}"),
    }
    assert_eq!(b.pool.state_root(), root, "refusal must not move pool state");
}

/// ATTACK 2: the note spent IN-POOL first (real M2 transfer); the
/// wallet endpoint must refuse the exit, and the refusal must not
/// write the exit ledger — the canonical registry decided.
#[test]
fn exit_for_in_pool_spent_note_refused() {
    let mut b = bound_fixture();
    let spend = in_pool_spend_bytes(&b);
    b.pool.submit_transfer_m2(&spend).expect("first in-pool spend is legitimate");
    assert_eq!(
        b.pool.spent_registry.lineage(&b.note_commitment).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );
    let root = b.pool.state_root();

    let err = submit(&mut b).expect_err("ATTACK SUCCEEDED: in-pool-spent note exited");
    match &err {
        ExitWalletError::RegistryRefusal(msg) => {
            assert!(msg.contains("already spent"), "got: {msg}")
        }
        other => panic!("expected a registry spent refusal, got: {other:?}"),
    }
    assert!(
        !b.ledger.is_note_spent(&b.note_commitment),
        "refused exit must not write the exit ledger"
    );
    assert!(!b.pool.spent_registry.is_pair_nullifier_spent(&b.pair_nullifier));
    assert_eq!(b.pool.state_root(), root, "refusal must not move pool state");
}

/// ATTACK 3: double-exit — the same signed exit bytes and evidence
/// submitted through the endpoint twice. The replay is refused and
/// the pool state root does not move.
#[test]
fn double_exit_attempt_refused() {
    let mut b = bound_fixture();
    submit(&mut b).expect("first exit submission must succeed");
    let root = b.pool.state_root();

    let err = submit(&mut b).expect_err("ATTACK SUCCEEDED: double exit accepted");
    match &err {
        ExitWalletError::RegistryRefusal(msg) => {
            assert!(msg.contains("already spent"), "got: {msg}")
        }
        ExitWalletError::ForceExit(ForceExitError::DoubleClaim) => {}
        other => panic!("expected a spent/double-claim refusal, got: {other:?}"),
    }
    assert_eq!(b.pool.state_root(), root, "double-exit refusal must not move state");
    assert_eq!(
        b.pool.spent_registry.lineage(&b.note_commitment).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT },
        "exactly one exit mark, at the first height"
    );
}

/// The endpoint pins the evidence to the holder's own position:
/// evidence naming a different vault/nullifier than the signed
/// exit is refused before anything is spent anywhere.
#[test]
fn submit_refuses_evidence_for_a_different_exit() {
    let mut b = bound_fixture();
    let other_vault = Outpoint { tx_hash: [0x77; 32], vout: 0 };
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&b.pair_nullifier);
    let foreign = ConfirmedExitEvidence::from_l1_observation(other_vault, payload).unwrap();
    let root = b.pool.state_root();

    let err = submit_force_exit(
        &mut b.pool,
        &mut b.ledger,
        &b.binding,
        &b.position,
        &b.signed_raw,
        &foreign,
        EXIT_HEIGHT,
    )
    .expect_err("evidence for a different exit must be refused");
    assert!(
        matches!(err, ExitWalletError::PositionMismatch(_)),
        "got: {err:?}"
    );
    assert!(!b.pool.spent_registry.is_note_spent(&b.note_commitment));
    assert!(!b.ledger.is_note_spent(&b.note_commitment));
    assert_eq!(b.pool.state_root(), root);
}
