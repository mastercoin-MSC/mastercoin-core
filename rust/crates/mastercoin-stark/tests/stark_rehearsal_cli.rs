//! Signet rehearsal CLI coverage (issue #751): the library-level
//! rehearse flow (honest ACCEPT plus flipped-byte, wrong-network,
//! and oversized-proof refusals), witness/statement file
//! roundtrips, mainnet refusal, and binary-level `keygen`,
//! `prove`, `verify`, and `rehearse` tests (exit codes, file
//! handoff, and ACCEPT/REFUSED output).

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
    // Both rehearsal addresses are signet addresses (`smscp1`,
    // distinct from testnet `tmscp1` and regtest `rmscp1`) that
    // decode back under exactly the signet network.
    assert!(report.sender_address.starts_with("smscp1"), "sender: {}", report.sender_address);
    assert!(report.recipient_address.starts_with("smscp1"), "recipient: {}", report.recipient_address);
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
    // Seeds arrive via --seed-file (or stdin), never argv (B-3).
    let dir = std::env::temp_dir()
        .join(format!("mcb-stark-keygen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let seed_path = dir.join("seed.hex").to_string_lossy().into_owned();
    std::fs::write(&seed_path, &seed_hex).expect("write seed file");
    let out = std::process::Command::new(bin)
        .args(["keygen", "--network", "signet", "--seed-file", &seed_path])
        .output()
        .expect("keygen runs");
    assert!(out.status.success(), "keygen failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let (_sk, pk) = keypair_from_seed(LedgerNetwork::Signet, &[1u8; 32]);
    let expected = encode_private_address(LedgerNetwork::Signet, &pk);
    assert!(stdout.contains(&expected), "address {expected} missing from: {stdout}");
    assert!(!stdout.contains(&seed_hex), "seed material must never be printed: {stdout}");

    let out = std::process::Command::new(bin)
        .args(["keygen", "--network", "mainnet", "--seed-file", &seed_path])
        .output()
        .expect("mainnet keygen runs");
    assert!(!out.status.success(), "mainnet keygen must exit non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("mainnet"), "refusal names mainnet: {stderr}");

    // B-3 attack: a raw seed on argv is refused by name (spec
    // §5) and never echoed back.
    let out = std::process::Command::new(bin)
        .args(["keygen", "--network", "signet", "--seed-hex", &seed_hex])
        .output()
        .expect("seed-hex keygen runs");
    assert_eq!(out.status.code(), Some(2), "--seed-hex must be a usage refusal");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--seed-hex is refused"), "refusal names the flag: {stderr}");
    assert!(!stderr.contains(&seed_hex), "seed must not be echoed: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// B-3 attacks: `parse_kv` must never echo a malformed witness
/// line (it may be secret key material), and the public
/// `proof_inspect` parsers must refuse crafted/oversized
/// inputs without unbounded allocation.
#[test]
fn attack_secret_echo_and_unbounded_deserialize_refused() {
    use mastercoin_stark::proof_inspect::{
        parse_degree_bits, parse_opened_evaluations, with_degree_bits,
    };
    use mastercoin_stark::rehearsal::parse_kv;
    let secret = "ab".repeat(32);
    let err = parse_kv(&format!("mode=shield\n{secret}\n")).expect_err("malformed line refuses");
    assert!(!err.0.contains(&secret), "error must not echo input: {}", err.0);
    assert!(err.0.contains("line 2"), "error names line only: {}", err.0);

    // Crafted bincode length prefix (Vec len = u64::MAX) and
    // an over-cap input: both refuse as `None`, no abort.
    let crafted = u64::MAX.to_le_bytes().repeat(4);
    assert_eq!(parse_degree_bits(&crafted), None);
    assert!(parse_opened_evaluations(&crafted).is_none());
    assert!(with_degree_bits(&crafted, 8).is_none());
    let oversized = vec![0u8; 262_145];
    assert_eq!(parse_degree_bits(&oversized), None);
    assert!(parse_opened_evaluations(&oversized).is_none());
    assert!(with_degree_bits(&oversized, 8).is_none());
}

fn run_bin(args: &[&str]) -> (i32, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_mastercoin-stark-rehearsal"))
        .args(args)
        .output()
        .expect("rehearsal binary runs");
    (
        out.status.code().expect("binary exits with a code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Binary-level `prove` -> `verify` roundtrip plus tampered-proof,
/// tampered-statement, and oversized-proof refusals: exit code 0
/// with ACCEPT for the honest files, exit code 1 with REFUSED for
/// every attack. Drives the real binary and its file handoff, not
/// the library functions behind it.
#[test]
fn binary_prove_verify_roundtrip_and_refusals() {
    let dir = std::env::temp_dir()
        .join(format!("mcb-stark-cli-prove-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let p = |name: &str| dir.join(name).to_string_lossy().into_owned();

    let demo = demo_transfer(LedgerNetwork::Signet);
    std::fs::write(p("witness.txt"), encode_witness(&demo.request)).expect("write witness");

    // prove: exit 0, reports the size, writes both files.
    let (code, stdout, stderr) = run_bin(&[
        "prove",
        "--network", "signet",
        "--witness", &p("witness.txt"),
        "--proof-out", &p("proof.bin"),
        "--public-inputs-out", &p("statement.txt"),
    ]);
    assert_eq!(code, 0, "prove must succeed: {stdout} {stderr}");
    assert!(stdout.contains("proof size:"), "prove reports size: {stdout}");
    let proof = std::fs::read(p("proof.bin")).expect("proof file written");
    assert!(!proof.is_empty() && proof.len() <= MAX_STARK_PROOF_BYTES, "proof within cap");
    let statement_text = std::fs::read_to_string(p("statement.txt")).expect("statement written");
    decode_statement(&statement_text).expect("written statement decodes");

    // verify honest: exit 0, ACCEPT.
    let verify = |proof: &str, inputs: &str| {
        run_bin(&["verify", "--network", "signet", "--proof", proof, "--public-inputs", inputs])
    };
    let (code, stdout, stderr) = verify(&p("proof.bin"), &p("statement.txt"));
    assert_eq!(code, 0, "honest verify exits 0: {stdout} {stderr}");
    assert!(stdout.contains("ACCEPT"), "honest verify prints ACCEPT: {stdout}");

    // Tampered proof byte: exit 1, REFUSED.
    let mut flipped = proof.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 1;
    std::fs::write(p("proof-flipped.bin"), &flipped).expect("write flipped proof");
    let (code, stdout, _) = verify(&p("proof-flipped.bin"), &p("statement.txt"));
    assert_eq!(code, 1, "flipped proof exits 1: {stdout}");
    assert!(stdout.contains("REFUSED"), "flipped proof prints REFUSED: {stdout}");

    // Tampered statement (zeroed output commitment): exit 1, REFUSED.
    let mut forged = decode_statement(&statement_text).expect("decode statement");
    forged.new_commitments[1] = [0u8; 32];
    std::fs::write(p("statement-forged.txt"), encode_statement(&forged))
        .expect("write forged statement");
    let (code, stdout, _) = verify(&p("proof.bin"), &p("statement-forged.txt"));
    assert_eq!(code, 1, "forged statement exits 1: {stdout}");
    assert!(stdout.contains("REFUSED"), "forged statement prints REFUSED: {stdout}");

    // Oversized proof (one byte over the cap): exit 1, REFUSED.
    std::fs::write(p("proof-oversized.bin"), vec![0u8; 262_145]).expect("write oversized");
    let (code, stdout, _) = verify(&p("proof-oversized.bin"), &p("statement.txt"));
    assert_eq!(code, 1, "oversized proof exits 1: {stdout}");
    assert!(stdout.contains("REFUSED"), "oversized proof prints REFUSED: {stdout}");
    assert!(stdout.contains("ProofTooLarge"), "oversized names the cap error: {stdout}");

    // Wrong network: exit 1, REFUSED.
    let (code, stdout, _) = run_bin(&[
        "verify",
        "--network", "regtest",
        "--proof", &p("proof.bin"),
        "--public-inputs", &p("statement.txt"),
    ]);
    assert_eq!(code, 1, "wrong-network verify exits 1: {stdout}");
    assert!(stdout.contains("REFUSED"), "wrong network prints REFUSED: {stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Binary-level `rehearse`: exit 0 with a PASS transcript on
/// signet, and a non-zero refusal on mainnet.
#[test]
fn binary_rehearse_passes_and_refuses_mainnet() {
    let (code, stdout, stderr) = run_bin(&["rehearse", "--network", "signet"]);
    assert_eq!(code, 0, "rehearse exits 0: {stdout} {stderr}");
    assert!(stdout.contains("honest verify: ACCEPT"), "transcript: {stdout}");
    assert!(stdout.contains("result: PASS"), "transcript: {stdout}");

    let (code, _stdout, stderr) = run_bin(&["rehearse", "--network", "mainnet"]);
    assert_ne!(code, 0, "mainnet rehearse must exit non-zero");
    assert!(stderr.contains("mainnet"), "refusal names mainnet: {stderr}");
}
