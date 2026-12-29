//! Wave 8B Adversarial Security Audit Regression Suite (`mastercoin-shielded`).
//!
//! Live exploit reproductions & constant-time checks:
//! 1. CRITICAL S-01: Empty `allowed_asset_ids` in `verify_transfer_v2` fails closed (blocks `2*G` inflation).
//! 2. HIGH S-02: `[0u8; 33]` (`INFINITY`) operator pubkey cannot forge `QuorumCheckpoint` or `BlockQuorumCheckpoint`.
//! 3. CRITICAL F-06: Unpinned `BindingRegistry::bind()` cannot be hijacked via forged `old_vault` in `rotate()`,
//!    and `VaultDescriptor::validate()` enforces BIP-65 block-height boundary (`cltv_height < 500_000_000`).
//! 4. HIGH S-03: `ProveV2Request` / `ProveM2Request` 40-byte OOM payloads fail closed without panic.
//! 5. HIGH S-03: `verify_range` rejects non-canonical scalars (`>= N`).
//! 6. CT smoke check: `point_add_ct(scalar_mul_ct(0, H), r*G)` produces exact `r*G` cleanly for dummy outputs.

use std::collections::BTreeMap;

use mastercoin_shielded::force_exit::{
    BindingRegistry, ExitLedger, ForceExitError, Outpoint, VaultDescriptor, VaultOuterForm,
    DENOMINATIONS_SATS,
};
use mastercoin_shielded::operator::{BlockQuorumCheckpoint, QuorumCheckpoint};
use mastercoin_shielded::secp256k1::{
    asset_generator, mul_g_ct, point_add_ct, scalar_mul_ct, AffinePoint, Scalar,
};
use mastercoin_shielded::shielded::{
    prove_schnorr, verify_range, BitProof, RangeProof, SchnorrProof, RANGE_BITS,
};
use mastercoin_shielded::shielded_m2::ProveM2Request;
use mastercoin_shielded::shielded_v2::{
    verify_transfer_v2, ProveV2Request, ShieldedInputV2, ShieldedOutputV2, ShieldedTransferV2,
    WIRE_VERSION_V2,
};

#[test]
fn wave8b_s01_verify_transfer_v2_refuses_empty_allowed_asset_ids() {
    let pool_id = [0x11u8; 32];
    let tx = ShieldedTransferV2 {
        version: WIRE_VERSION_V2,
        pool_id,
        inputs: vec![],
        outputs: vec![],
        exits: vec![],
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    // Even with a syntactically valid 1-input/1-output shell, empty `allowed_asset_ids`
    // MUST fail closed before accepting arbitrary `out.asset_tag = 2*G`.
    let ring = vec![(mul_g_ct(Scalar::from_u64(1)), mul_g_ct(Scalar::from_u64(2)))];
    let err = verify_transfer_v2(&ring, &pool_id, &[], &tx).unwrap_err();
    assert!(!err.is_empty());

    // Build a 1-input/1-output transfer with `asset_tag = 2*G` (known DL w.r.t. G!) and empty allowlist.
    let two_g = mul_g_ct(Scalar::from_u64(2)).to_bytes();
    let tx_2g = ShieldedTransferV2 {
        version: WIRE_VERSION_V2,
        pool_id,
        inputs: vec![ShieldedInputV2 {
            ring_size: 1,
            c_in_blinded: mul_g_ct(Scalar::from_u64(3)).to_bytes(),
            nullifier: mul_g_ct(Scalar::from_u64(4)).to_bytes(),
            proof: mastercoin_shielded::shielded_v2::InputProofV2::Linear(
                mastercoin_shielded::shielded::RingProof {
                    c0: Scalar::ZERO,
                    responses: vec![],
                },
            ),
        }],
        outputs: vec![ShieldedOutputV2 {
            commitment: two_g,
            asset_tag: two_g,
            note_pk: mul_g_ct(Scalar::from_u64(5)).to_bytes(),
            envelope_bytes: vec![],
            range_proof: mastercoin_shielded::bulletproofs::prove_bulletproof_64_with_base(
                1,
                Scalar::from_u64(7),
                mul_g_ct(Scalar::from_u64(2)),
                b"test",
            ),
        }],
        exits: vec![],
        balance_proof: prove_schnorr(Scalar::from_u64(9), b"test"),
    };
    let err2 = verify_transfer_v2(&ring, &pool_id, &[], &tx_2g).unwrap_err();
    assert!(
        err2.contains("allowed_asset_ids must be non-empty"),
        "CRITICAL S-01: expected fail-closed empty allowlist error, got: {err2}"
    );
}

#[test]
fn wave8b_s02_operator_quorum_rejects_infinity_zero_pubkey_forgery() {
    let pool_id = [0x22u8; 32];
    let state_root = [0x33u8; 32];
    let block_hash = [0x44u8; 32];
    let supply_root = [0x55u8; 32];

    // Forged signature for pubkey = [0u8; 33] (INFINITY): any s with r_point = s * G
    // satisfies s*G + e*INFINITY == r_point!
    let forged_s = Scalar::from_u64(42);
    let forged_r = mul_g_ct(forged_s).to_bytes();
    let forged_sig = SchnorrProof {
        r_point: forged_r,
        s: forged_s,
    }
    .serialize();

    let mut pks = BTreeMap::new();
    pks.insert("op-zero".to_string(), [0u8; 33]);
    let mut atts = BTreeMap::new();
    atts.insert("op-zero".to_string(), forged_sig);

    let cp = QuorumCheckpoint {
        pool_id,
        epoch: 1,
        state_root,
        attestations: atts.clone(),
    };
    assert!(
        !cp.verify_quorum(&pks, 1),
        "HIGH S-02: QuorumCheckpoint MUST reject [0u8; 33] INFINITY operator forgery"
    );

    let bcp = BlockQuorumCheckpoint {
        pool_id,
        epoch: 1,
        block_height: 100,
        block_hash,
        state_root,
        supply_root,
        attestations: atts,
    };
    assert!(
        !bcp.verify_quorum(&pks, 1),
        "HIGH S-02: BlockQuorumCheckpoint MUST reject [0u8; 33] INFINITY operator forgery"
    );
}

#[test]
fn wave8b_f06_force_exit_rejects_unpinned_bind_rotation_and_bip65_timestamp_cltv() {
    let holder = mul_g_ct(Scalar::from_u64(11)).to_bytes();
    let attacker = mul_g_ct(Scalar::from_u64(12)).to_bytes();
    let ops = [
        mul_g_ct(Scalar::from_u64(21)).to_bytes(),
        mul_g_ct(Scalar::from_u64(22)).to_bytes(),
        mul_g_ct(Scalar::from_u64(23)).to_bytes(),
    ];
    let denom = DENOMINATIONS_SATS[0];

    // 1. BIP-65 timestamp threshold (>= 500_000_000) MUST fail VaultDescriptor::validate!
    let bad_cltv_res = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        denom,
        holder,
        ops,
        500_000_000,
        [0x77u8; 32],
    );
    assert_eq!(bad_cltv_res.unwrap_err(), ForceExitError::ScriptMismatch);

    // 2. Invalid denomination MUST fail BindingRegistry::bind()!
    let mut reg = BindingRegistry::new(0);
    let note_cm = mul_g_ct(Scalar::from_u64(31)).to_bytes();
    let op1 = Outpoint {
        tx_hash: [0xA1u8; 32],
        vout: 0,
    };
    assert_eq!(
        reg.bind(&note_cm, &op1, 12345).unwrap_err(),
        ForceExitError::InvalidDenomination
    );

    // 3. Unpinned BindingRegistry::bind() MUST NOT allow forged old_vault takeover in rotate()!
    reg.bind(&note_cm, &op1, denom).unwrap();
    let forged_old_vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        denom,
        attacker,
        ops,
        100_000,
        [0x88u8; 32],
    )
    .unwrap();
    let new_vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        denom,
        attacker,
        ops,
        100_000,
        [0x99u8; 32],
    )
    .unwrap();
    let op2 = Outpoint {
        tx_hash: [0xA2u8; 32],
        vout: 0,
    };
    let ledger = ExitLedger::new();
    let err = reg
        .rotate(
            &note_cm,
            &op1,
            &forged_old_vault,
            &op2,
            &new_vault,
            &attacker,
            &attacker,
            &ledger,
        )
        .unwrap_err();
    assert_eq!(
        err,
        ForceExitError::BindingMismatch,
        "CRITICAL F-06: unpinned bind() entry must refuse rotate() against fabricated old_vault"
    );
}

#[test]
fn wave8b_s03_prove_requests_block_40_byte_oom_and_verify_range_blocks_noncanonical() {
    // 40-byte payload claiming 0xFFFF_FFFF ring elements -> must return Err, never OOM-panic!
    let mut oom_v2 = vec![0u8; 40];
    oom_v2[32..36].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    assert!(ProveV2Request::deserialize(&oom_v2).is_err());

    let mut oom_m2 = vec![0u8; 40];
    oom_m2[32..34].copy_from_slice(&0u16.to_be_bytes()); // 0 assets
    oom_m2[34..38].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // 4B pool notes!
    assert!(ProveM2Request::deserialize(&oom_m2).is_err());

    // verify_range must reject non-canonical scalars (>= secp256k1 N)
    let non_canon = Scalar([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);
    assert!(!non_canon.is_canonical());
    let fake_bit = BitProof {
        c_bit: mul_g_ct(Scalar::from_u64(1)).to_bytes(),
        c0: non_canon,
        s0: Scalar::from_u64(1),
        s1: Scalar::from_u64(1),
    };
    let bad_rp = RangeProof {
        bits: vec![fake_bit; RANGE_BITS],
    };
    assert!(!verify_range(mul_g_ct(Scalar::from_u64(1)), &bad_rp, b"ctx"));

    // Verify constant-time point_add_ct handles amount == 0 (INFINITY + r*G) identically.
    let h = asset_generator(1);
    let r = Scalar::from_u64(999);
    let c_zero = point_add_ct(scalar_mul_ct(Scalar::from_u64(0), h), mul_g_ct(r));
    assert_eq!(c_zero, mul_g_ct(r));
    assert_ne!(c_zero, AffinePoint::INFINITY);
}
