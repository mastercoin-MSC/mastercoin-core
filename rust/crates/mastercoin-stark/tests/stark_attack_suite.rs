//! Circuit-logic subset of the Slice A adversarial attack matrix
//! (STARK-PRIVATE-TRANSFER-SPEC §4): tests #3, #4, #12, #13, with
//! their exact frozen names. The state-level tests (#1, #2, #5–#11,
//! #14) live in `mastercoin-ledger-core/tests/stark_private_attack_suite.rs`.
//!
//! Slice A has no prover yet (`Plonky3PrivateVerifier` is a
//! fail-closed skeleton), so these tests exercise the frozen AIR
//! equations as mirrored in `mastercoin_stark::balance` and the
//! public-input builder. Slice B re-runs the same attacks against
//! real proofs; these tests must keep passing unchanged.

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateProofVerifier,
    PrivateTransferStatement, BABY_BEAR_P,
};
use mastercoin_stark::balance::{
    check_conservation_limbs, check_conservation_u64, check_dummy_amount,
    check_note_asset_binding,
};
use mastercoin_stark::digest::{split_u32_be, split_u64_be, StarkDigest};
use mastercoin_stark::params::{
    FRI_LOG_BLOWUP, FRI_NUM_QUERIES, FRI_QUERY_POW_BITS, HIDING_REQUIRED,
    PINNED_PLONKY3_VERSION,
};
use mastercoin_stark::public_inputs::build_public_inputs;
use mastercoin_stark::Plonky3PrivateVerifier;

#[test]
fn attack_conservation_u64_and_mod_p_wrap_mint_refused() {
    // Liveness: exact conservation (incl. a shield) must pass.
    assert!(check_conservation_u64([500, 0], [300, 200], PrivateDeltaMode::Transfer, 0).is_ok());
    assert!(check_conservation_u64([0, 0], [400, 100], PrivateDeltaMode::Shield, 500).is_ok());

    // Mod-p wrap mint: out_0 = in_0 + p is congruent mod p but is not
    // integer conservation; the carry ripple refuses it.
    let p = u64::from(BABY_BEAR_P);
    assert!(
        matches!(
            check_conservation_u64([500, 0], [500 + p, 0], PrivateDeltaMode::Transfer, 0),
            Err(LedgerError::InvalidStarkProof)
        ),
        "out = in + p must refuse, not wrap inside the field"
    );

    // u64 wrap mint: out_0 + out_1 = 2^64 + in_0 needs a nonzero top
    // carry, which constraint 5 forbids.
    assert!(
        matches!(
            check_conservation_limbs(
                &[split_u64_be(u64::MAX), split_u64_be(0)],
                &[split_u64_be(0), split_u64_be(0)],
                PrivateDeltaMode::Shield,
                &split_u64_be(1),
            ),
            Err(LedgerError::InvalidStarkProof)
        ),
        "2^64 wrap must refuse via the forced zero top carry"
    );

    // A non-limb witness (>= 2^16 in one limb) refuses outright; it is
    // never truncated into a valid smaller amount. (The third leg of
    // spec attack #3, unshielding past the turnstile supply, is a
    // ledger-state check and is covered as
    // `unshield_turnstile_exceeded_refused` in the ledger suite.)
    assert!(matches!(
        check_conservation_limbs(
            &[[0, 0, 0, 0x1_0000], [0, 0, 0, 0]],
            &[[0, 0, 0, 0], [0, 0, 0, 0]],
            PrivateDeltaMode::Transfer,
            &[0, 0, 0, 0],
        ),
        Err(LedgerError::InvalidStarkProof)
    ));
}

#[test]
fn attack_cross_asset_note_mix_refused() {
    // Liveness: a witness bound to the public asset passes, and the
    // public inputs carry that asset at the frozen slot [5..7].
    assert!(check_note_asset_binding(1, &split_u32_be(1)).is_ok());
    let mut words = [0u32; 8];
    words[0] = 7;
    let d = StarkDigest(words).to_bytes();
    let statement = PrivateTransferStatement {
        asset: 1,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: d,
        nullifiers: [d, d],
        new_commitments: [d, d],
    };
    let pi = build_public_inputs(LedgerNetwork::Mainnet, &statement).expect("public inputs");
    assert_eq!((pi[5], pi[6]), (0, 1), "public asset_id limbs");

    // Attack: the spent note was committed to asset 2 while the
    // statement declares asset 1. The asset binding refuses, which is
    // the same check that makes `cm_in` mismatch inside the AIR.
    assert!(
        matches!(
            check_note_asset_binding(statement.asset, &split_u32_be(2)),
            Err(LedgerError::InvalidStarkProof)
        ),
        "note for asset 2 must not spend against public asset 1"
    );
}

#[test]
fn attack_dummy_input_nonzero_amount_inflation_refused() {
    // Liveness: dummy with zero value, and a real input with value.
    assert!(check_dummy_amount(true, &split_u64_be(0)).is_ok());
    assert!(check_dummy_amount(false, &split_u64_be(500)).is_ok());

    // Attack: `is_dummy_0 = 1` (Merkle check skipped) carrying 500.
    assert!(
        matches!(
            check_dummy_amount(true, &split_u64_be(500)),
            Err(LedgerError::InvalidStarkProof)
        ),
        "is_dummy * amount == 0 must refuse a valued dummy input"
    );
    // Even a single nonzero high limb is value.
    assert!(matches!(
        check_dummy_amount(true, &[1, 0, 0, 0]),
        Err(LedgerError::InvalidStarkProof)
    ));
}

#[test]
fn attack_zk_blinding_randomization_and_witness_nonleakage() {
    // Slice A has no prover, so the statistical leg of spec attack #13
    // (prove twice, compare bytes, scan for witness patterns) lands in
    // Slice B with the proving path. What Slice A pins here is that
    // the hiding machinery is non-optional and correctly sized, and
    // that the skeleton verifier accepts — and therefore leaks —
    // nothing.
    assert!(HIDING_REQUIRED, "HidingFriPcs must stay mandatory (spec §2.2)");
    assert_eq!(PINNED_PLONKY3_VERSION, "=0.8.0");
    assert!(FRI_NUM_QUERIES * FRI_LOG_BLOWUP >= 128, "query soundness floor");
    assert_eq!(FRI_QUERY_POW_BITS, 16);

    let verifier = Plonky3PrivateVerifier;
    let mut words = [0u32; 8];
    words[0] = 3;
    let d = StarkDigest(words).to_bytes();
    let statement = PrivateTransferStatement {
        asset: 1,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: d,
        nullifiers: [d, d],
        new_commitments: [d, d],
    };
    let big = [0u8; 1024];
    let proofs: [&[u8]; 3] = [&[], b"sk-and-salt-would-be-here", &big];
    for proof in proofs {
        assert!(
            matches!(
                verifier.verify_private_transfer(LedgerNetwork::Mainnet, &statement, proof),
                Err(LedgerError::InvalidStarkProof)
            ),
            "the Slice A skeleton must refuse every proof (fail-closed)"
        );
    }
}
