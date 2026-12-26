//! Focused secret-handling checks: secret-bearing types must not leak
//! secret material through `Debug`, and explicit `zeroize()` must scrub it.

use mastercoin_shielded::operator::OperatorEndpoint;
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::shielded_m2::{BlindedOutputSpecM2, DecoyInputWitnessM2};
use mastercoin_shielded::wallet_daemon::DecryptedNote;

#[test]
fn debug_output_never_contains_secret_material() {
    let note = DecryptedNote {
        asset_id: 2,
        amount: 42,
        total_blinding: [0xabu8; 32],
        memo: b"do-not-print-memo".to_vec(),
    };
    let dbg = format!("{:?}", note);
    assert!(dbg.contains("[redacted]"), "got: {dbg}");
    assert!(!dbg.contains("do-not-print-memo"), "got: {dbg}");
    assert!(!dbg.contains("171"), "blinding byte leaked in Debug: {dbg}");

    let ep = OperatorEndpoint {
        operator_id: "op1".into(),
        addr: "127.0.0.1:19001".into(),
        pubkey_bytes: [2u8; 33],
        bearer_token_hex: "deadbeef-secret-token-value".into(),
    };
    let dbg = format!("{:?}", ep);
    assert!(dbg.contains("[redacted]"), "got: {dbg}");
    assert!(!dbg.contains("deadbeef-secret-token-value"), "got: {dbg}");
}

#[test]
fn zeroize_scrubs_witness_and_note_secrets() {
    let mut w = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1],
        secret_pos_in_ring: 0,
        amount: 1,
        asset_id: 2,
        blinding: Scalar::from_u64(7),
        note_sk: Scalar::from_u64(9),
    };
    w.zeroize();
    assert_eq!(w.blinding, Scalar::ZERO);
    assert_eq!(w.note_sk, Scalar::ZERO);

    let mut spec = BlindedOutputSpecM2 {
        amount: 1,
        asset_id: 2,
        note_pk: [2u8; 33],
        envelope_bytes: Vec::new(),
        r_a: Some(Scalar::from_u64(3)),
        r_v: Some(Scalar::from_u64(4)),
    };
    spec.zeroize();
    assert_eq!(spec.r_a, Some(Scalar::ZERO));
    assert_eq!(spec.r_v, Some(Scalar::ZERO));

    let mut note = DecryptedNote {
        asset_id: 2,
        amount: 42,
        total_blinding: [0xffu8; 32],
        memo: vec![1, 2, 3],
    };
    note.zeroize();
    assert_eq!(note.total_blinding, [0u8; 32]);
    assert_eq!(note.memo, [0u8; 3]);
}
