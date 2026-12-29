//! Adversarial boundary tests for remaining Wave 8B follow-up guards:
//! public-exit `i64::MAX` caps, wire cardinality, force-exit denomination /
//! CLTV / double-exit edges, and swap-lock ZK-core parity with `verify_transfer_m2`.

use mastercoin_shielded::force_exit::{
    derive_nullifier, BindingRegistry, ExitLedger, ForceExitError, Outpoint, VaultDescriptor,
    VaultOuterForm, CLTV_INITIAL_DELAY, CLTV_LOCKTIME_THRESHOLD, DENOMINATIONS_SATS,
};
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::shielded::{RingProof, SchnorrProof};
use mastercoin_shielded::shielded_m2::{
    verify_transfer_m2, DecoyInputM2, ShieldedTransferM2, WIRE_VERSION_M2,
};
use mastercoin_shielded::shielded_v2::{
    check_public_exit_amount_caps, check_transfer_cardinality, InputProofV2, ShieldedExitV2,
    ShieldedInputV2, ShieldedTransferV2, MAX_SHIELDED_EXIT_AMOUNT, MAX_WIRE_EXITS, MAX_WIRE_INPUTS,
    WIRE_VERSION_V2,
};
use mastercoin_shielded::swap_lock::verify_transfer_m2_zk_core;

fn dummy_schnorr() -> SchnorrProof {
    SchnorrProof {
        r_point: [0u8; 33],
        s: Scalar::ZERO,
    }
}

fn dummy_linear() -> InputProofV2 {
    InputProofV2::Linear(RingProof {
        c0: Scalar::ZERO,
        responses: Vec::new(),
    })
}

fn exit(asset_id: u32, amount: u64) -> ShieldedExitV2 {
    ShieldedExitV2 {
        asset_id,
        amount,
        exit_address: "mExitBoundary111111111111111111111".into(),
    }
}

fn dummy_m2(exits: Vec<ShieldedExitV2>) -> ShieldedTransferM2 {
    ShieldedTransferM2 {
        version: WIRE_VERSION_M2,
        pool_id: [0x11; 32],
        inputs: vec![DecoyInputM2 {
            ring_indices: vec![0, 1],
            c_in_blinded: [0x02; 33],
            nullifier: [0x02; 33],
            proof: dummy_linear(),
        }],
        outputs: Vec::new(),
        exits,
        balance_proof: dummy_schnorr(),
    }
}

fn dummy_v2(exits: Vec<ShieldedExitV2>) -> ShieldedTransferV2 {
    ShieldedTransferV2 {
        version: WIRE_VERSION_V2,
        pool_id: [0x11; 32],
        inputs: vec![ShieldedInputV2 {
            ring_size: 2,
            c_in_blinded: [0x02; 33],
            nullifier: [0x02; 33],
            proof: dummy_linear(),
        }],
        outputs: Vec::new(),
        exits,
        balance_proof: dummy_schnorr(),
    }
}

fn holder() -> [u8; 33] {
    mastercoin_shielded::force_exit::synthetic_pubkey(b"audit-holder")
}

fn ops() -> [[u8; 33]; 3] {
    [
        mastercoin_shielded::force_exit::synthetic_pubkey(b"audit-op1"),
        mastercoin_shielded::force_exit::synthetic_pubkey(b"audit-op2"),
        mastercoin_shielded::force_exit::synthetic_pubkey(b"audit-op3"),
    ]
}

#[test]
fn public_exit_caps_reject_zero_imax_umax_and_per_asset_overflow() {
    assert!(check_public_exit_amount_caps(&[exit(1, 0)], &[1], true).is_err());
    assert!(check_public_exit_amount_caps(&[exit(1, 1)], &[1], true).is_ok());
    assert!(
        check_public_exit_amount_caps(&[exit(1, MAX_SHIELDED_EXIT_AMOUNT)], &[1], true).is_ok()
    );
    assert!(
        check_public_exit_amount_caps(&[exit(1, MAX_SHIELDED_EXIT_AMOUNT + 1)], &[1], true)
            .is_err(),
        "i64::MAX+1 must fail closed"
    );
    assert!(
        check_public_exit_amount_caps(&[exit(1, u64::MAX)], &[1], true).is_err(),
        "u64::MAX must fail closed"
    );
    // Two exits that individually fit but whose sum exceeds i64::MAX.
    let half = (MAX_SHIELDED_EXIT_AMOUNT / 2) + 1;
    let err = check_public_exit_amount_caps(&[exit(1, half), exit(1, half)], &[1], true)
        .expect_err("per-asset sum > i64::MAX");
    assert!(err.contains("overflow"), "got {err}");
    // Distinct assets do not share a total.
    assert!(check_public_exit_amount_caps(
        &[
            exit(1, MAX_SHIELDED_EXIT_AMOUNT),
            exit(31, MAX_SHIELDED_EXIT_AMOUNT)
        ],
        &[1, 31],
        true
    )
    .is_ok());
}

#[test]
fn verify_paths_reject_overflow_exits_before_proof_work() {
    let pool_id = [0x11; 32];
    let notes: Vec<(
        mastercoin_shielded::secp256k1::AffinePoint,
        mastercoin_shielded::secp256k1::AffinePoint,
    )> = Vec::new();
    let allowed = [1u32];

    for amount in [0u64, MAX_SHIELDED_EXIT_AMOUNT + 1, u64::MAX] {
        let m2 = dummy_m2(vec![exit(1, amount)]);
        let e1 = verify_transfer_m2(&notes, &pool_id, &allowed, &m2).expect_err("m2");
        let e2 = verify_transfer_m2_zk_core(&notes, &pool_id, &allowed, &m2).expect_err("zk core");
        assert!(
            e1.contains("amount") || e1.contains("invalid") || e1.contains("exit"),
            "m2 amount {amount}: {e1}"
        );
        assert!(
            e2.contains("amount") || e2.contains("invalid") || e2.contains("exit"),
            "zk_core amount {amount}: {e2}"
        );

        let v2 = dummy_v2(vec![exit(1, amount)]);
        let e3 =
            mastercoin_shielded::shielded_v2::verify_transfer_v2(&notes, &pool_id, &allowed, &v2)
                .expect_err("v2");
        assert!(
            e3.contains("amount") || e3.contains("exit"),
            "v2 amount {amount}: {e3}"
        );
    }

    let overflow_pair = dummy_m2(vec![exit(1, MAX_SHIELDED_EXIT_AMOUNT), exit(1, 1)]);
    let err = verify_transfer_m2_zk_core(&notes, &pool_id, &allowed, &overflow_pair)
        .expect_err("zk core must cap per-asset totals");
    assert!(err.contains("overflow"), "got {err}");
}

#[test]
fn verify_paths_reject_cardinality_above_wire_caps() {
    assert!(check_transfer_cardinality(0, 1, 0).is_err());
    assert!(check_transfer_cardinality(1, 0, 0).is_err());
    assert!(check_transfer_cardinality(MAX_WIRE_INPUTS + 1, 1, 0).is_err());
    assert!(check_transfer_cardinality(1, 0, MAX_WIRE_EXITS + 1).is_err());
    assert!(check_transfer_cardinality(1, 1, 0).is_ok());

    let pool_id = [0x11; 32];
    let notes = Vec::new();
    let allowed = [1u32];
    let mut too_many = dummy_m2(vec![exit(1, 1)]);
    too_many.inputs = (0..(MAX_WIRE_INPUTS + 1))
        .map(|i| DecoyInputM2 {
            ring_indices: vec![0, 1],
            c_in_blinded: [0x02; 33],
            nullifier: {
                let mut n = [0x02; 33];
                n[32] = i as u8;
                n
            },
            proof: dummy_linear(),
        })
        .collect();
    assert!(verify_transfer_m2(&notes, &pool_id, &allowed, &too_many).is_err());
    assert!(verify_transfer_m2_zk_core(&notes, &pool_id, &allowed, &too_many).is_err());
}

#[test]
fn force_exit_bind_rejects_zero_non_denom_and_u64_max() {
    let mut reg = BindingRegistry::new(0);
    let mut note = [0u8; 33];
    note[0] = 0x02;
    note[1] = 9;
    let vault = Outpoint {
        tx_hash: [7u8; 32],
        vout: 0,
    };
    assert_eq!(
        reg.bind(&note, &vault, 0),
        Err(ForceExitError::InvalidDenomination)
    );
    assert_eq!(
        reg.bind(&note, &vault, 12_345),
        Err(ForceExitError::InvalidDenomination)
    );
    assert_eq!(
        reg.bind(&note, &vault, u64::MAX),
        Err(ForceExitError::InvalidDenomination)
    );
    assert_eq!(
        reg.bind(&note, &vault, (i64::MAX as u64) + 1),
        Err(ForceExitError::InvalidDenomination)
    );
    assert!(DENOMINATIONS_SATS.contains(&100_000));
    assert!(reg.bind(&note, &vault, 100_000).is_ok());
}

#[test]
fn force_exit_cltv_refuses_timestamp_mode_locktimes() {
    // funding_height + 26_208 >= 500_000_000 lands in timestamp-mode nLockTime.
    let funding = CLTV_LOCKTIME_THRESHOLD - CLTV_INITIAL_DELAY;
    let err = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        10_000,
        holder(),
        ops(),
        funding,
        [3u8; 32],
    )
    .expect_err("timestamp-mode CLTV must fail closed");
    assert_eq!(err, ForceExitError::ScriptMismatch);

    // Honest height still constructs.
    VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        10_000,
        holder(),
        ops(),
        200_000,
        [3u8; 32],
    )
    .expect("block-height CLTV");
}

#[test]
fn force_exit_double_exit_and_replay_are_refused() {
    let mut ledger = ExitLedger::new();
    let mut registry = BindingRegistry::new(0);
    let mut note = [0u8; 33];
    note[0] = 0x02;
    note[1] = 4;
    let vault = Outpoint {
        tx_hash: [8u8; 32],
        vout: 1,
    };
    registry.bind(&note, &vault, 100_000).unwrap();
    let nf = derive_nullifier(&note, &vault);
    let mut opreturn = b"MCEX".to_vec();
    opreturn.extend_from_slice(&nf);
    let evidence = mastercoin_shielded::force_exit::ConfirmedExitEvidence {
        vault_outpoint: vault,
        nullifier: nf,
        nullifier_opreturn: opreturn,
    };
    assert_eq!(
        ledger.import_confirmed_exit(&registry, Some(&evidence)),
        Ok(true)
    );
    assert_eq!(
        ledger.import_confirmed_exit(&registry, Some(&evidence)),
        Err(ForceExitError::DoubleClaim),
        "replay / double-exit of the same note must fail closed"
    );
}

#[test]
fn decompose_denominations_rejects_zero_and_reports_remainder() {
    assert_eq!(
        mastercoin_shielded::force_exit::decompose_denominations(0),
        Err(ForceExitError::ZeroAmount)
    );
    let (denoms, rem) =
        mastercoin_shielded::force_exit::decompose_denominations(100_000 + 123).unwrap();
    assert_eq!(denoms, vec![100_000]);
    assert_eq!(rem, 123);
}
