//! Wave 4A 10x cryptographer hardening regression tests for `mastercoin-pqsb`.

use mastercoin_pqsb::params::{SecurityProfile, POSITIONS_H};
use mastercoin_pqsb::prover::SpendWitness;
use mastercoin_pqsb::script::{codeseparator_suffix_starts, count_ops};
use mastercoin_pqsb::segwit_v0::{verify_segwit_spend, SegwitKeyMaterial, ThresholdSchedule};
use mastercoin_wire::Network;

#[test]
fn pushdata4_max_u32_length_fails_closed_without_overflow() {
    // OP_PUSHDATA4 (0x4e) with length 0xFFFF_FFFF followed by truncated payload.
    let script = [0x4e, 0xff, 0xff, 0xff, 0xff, 0x00];
    assert_eq!(count_ops(&script), None);
    assert_eq!(codeseparator_suffix_starts(&script), None);
}

#[test]
fn verify_segwit_spend_rejects_mismatched_witness_script_and_wrapper() {
    let seed = [0x42u8; 32];
    let km = SegwitKeyMaterial::from_seed_105(&seed, Network::Regtest).expect("keygen");
    let lock = km
        .public_lock(ThresholdSchedule::from_profile(SecurityProfile::Bits80))
        .expect("public_lock");
    let dummy_digests = [[0u8; 32]; POSITIONS_H + 1];
    let dummy_witness = SpendWitness { items: Vec::new() };

    // 1. Tampering with a single byte of witness_script (while keeping length & op count
    //    identical, e.g. flipping a byte inside the first 20-byte commitment push) MUST fail
    //    with InvalidParams before even evaluating witness items.
    let mut tampered_script_lock = lock.clone();
    tampered_script_lock.witness_script[5] ^= 0x01;
    let err = verify_segwit_spend(&tampered_script_lock, &dummy_digests, &dummy_witness)
        .expect_err("mismatched witness_script must error");
    assert!(
        err.to_string().contains("witness_script"),
        "unexpected error: {err}"
    );

    // 2. Tampering with wrapper (e.g. witness_program) MUST fail with InvalidParams.
    let mut tampered_wrapper_lock = lock.clone();
    tampered_wrapper_lock.wrapper.witness_program[0] ^= 0x80;
    let err = verify_segwit_spend(&tampered_wrapper_lock, &dummy_digests, &dummy_witness)
        .expect_err("mismatched wrapper must error");
    assert!(
        err.to_string().contains("wrapper"),
        "unexpected error: {err}"
    );
}
