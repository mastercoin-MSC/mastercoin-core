//! Signet rehearsal CLI coverage (issue #751): the library-level
//! rehearse flow (honest ACCEPT plus flipped-byte, wrong-network,
//! and oversized-proof refusals), witness/statement file
//! roundtrips, mainnet refusal, and a binary `keygen` smoke test.
//! Exactly one proof is generated here (inside `run_rehearsal`).

use mastercoin_ledger_core::{LedgerError, LedgerNetwork, MAX_STARK_PROOF_BYTES};
use mastercoin_stark::rehearsal::{
    decode_statement, decode_witness, demo_transfer, encode_statement, encode_witness,
    parse_network_name, run_rehearsal,
};
use mastercoin_stark::{
    decode_private_address_for, encode_private_address, keypair_from_seed, prove_private_transfer,
};

#[test]
fn rehearsal_honest_accept_and_three_refusals() {
    let report = run_rehearsal(LedgerNetwork::Signet).expect("signet rehearsal runs");
    println!("{}", report.transcript());
    assert!(report.honest_accepted, "honest proof must verify");
    assert!(report.flipped_byte_refused, "flipped proof byte must refuse");
    assert_eq!(report.flipped_byte_error, Some(LedgerError::InvalidStarkProof));
    assert!(report.wrong_network_refused, "wrong-network replay must refuse");
    assert_eq!(report.wrong_network_error, Some(LedgerError::InvalidStarkProof));
    assert!(report.oversized_refused, "oversized proof must refuse");
    assert_eq!(report.oversized_error, Some(LedgerError::ProofTooLarge));
    assert_eq!(report.oversized_len, MAX_STARK_PROOF_BYTES + 1);
    assert!(
        report.proof_len <= MAX_STARK_PROOF_BYTES,
        "proof {} exceeds cap {MAX_STARK_PROOF_BYTES}",
        report.proof_len
    );
    assert!(report.all_passed());
    // Both rehearsal addresses are signet (test-network) addresses
    // that decode back under the signet network class.
    assert!(report.sender_address.starts_with("tmscp1"), "sender: {}", report.sender_address);
    assert!(report.recipient_address.starts_with("tmscp1"), "recipient: {}", report.recipient_address);
    decode_private_address_for(LedgerNetwork::Signet, &report.sender_address).expect("sender decodes");
    decode_private_address_for(LedgerNetwork::Signet, &report.recipient_address)
        .expect("recipient decodes");
    let transcript = report.transcript();
    assert!(transcript.contains("honest verify: ACCEPT"), "{transcript}");
    assert!(transcript.contains("262144"), "transcript names the cap: {transcript}");
    assert!(transcript.contains("result: PASS"), "{transcript}");
}

#[test]
fn mainnet_refused_by_cli_layer_and_engine() {
    let e = parse_network_name("mainnet").expect_err("CLI refuses mainnet");
    assert!(e.0.contains("mainnet"), "refusal names mainnet: {e}");
    assert!(run_rehearsal(LedgerNetwork::Mainnet).is_err(), "rehearsal refuses mainnet");
    // The engine itself refuses mainnet before any proving work.
    let demo = demo_transfer(LedgerNetwork::Signet);
    let r = &demo.request;
    assert!(matches!(
        prove_private_transfer(
            LedgerNetwork::Mainnet,
            r.asset,
            r.mode,
            r.delta_amount,
            r.bound_account,
            r.merkle_root,
            &r.witness,
        ),
        Err(LedgerError::InvalidStarkProof)
    ));
}

#[test]
fn witness_and_statement_files_roundtrip() {
    let demo = demo_transfer(LedgerNetwork::Signet);
    let witness_text = encode_witness(&demo.request);
    assert_eq!(decode_witness(&witness_text).expect("witness decodes"), demo.request);
    // Corrupting a required value must refuse, never default.
    let broken = witness_text.replacen("output0_amount=60", "output0_amount=many", 1);
    assert!(decode_witness(&broken).is_err(), "non-numeric amount refuses");
    let statement = mastercoin_ledger_core::PrivateTransferStatement {
        asset: demo.request.asset,
        mode: demo.request.mode,
        delta_amount: 0,
        bound_account: None,
        merkle_root: demo.request.merkle_root,
        nullifiers: [[1u8; 32], [2u8; 32]],
        new_commitments: [[3u8; 32], [4u8; 32]],
    };
    // [1u8;32] etc. are canonical digests (every word 0x01010101 < p).
    let statement_text = encode_statement(&statement);
    assert_eq!(decode_statement(&statement_text).expect("statement decodes"), statement);
}

#[test]
fn binary_keygen_prints_address_only_and_refuses_mainnet() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-stark-rehearsal");
    let seed_hex = "01".repeat(32);
    let out = std::process::Command::new(bin)
        .args(["keygen", "--network", "signet", "--seed-hex", &seed_hex])
        .output()
        .expect("keygen runs");
    assert!(out.status.success(), "keygen failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let (_sk, pk) = keypair_from_seed(LedgerNetwork::Signet, &[1u8; 32]);
    let expected = encode_private_address(LedgerNetwork::Signet, &pk);
    assert!(stdout.contains(&expected), "address {expected} missing from: {stdout}");
    assert!(!stdout.contains(&seed_hex), "seed material must never be printed: {stdout}");

    let out = std::process::Command::new(bin)
        .args(["keygen", "--network", "mainnet", "--seed-hex", &seed_hex])
        .output()
        .expect("mainnet keygen runs");
    assert!(!out.status.success(), "mainnet keygen must exit non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("mainnet"), "refusal names mainnet: {stderr}");
}
