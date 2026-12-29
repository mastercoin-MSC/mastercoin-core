//! Regression coverage for the #1031 follow-up fixes: preflight argv redaction,
//! bounded DLEQ reads, and `--hold-before-claim` refused outside regtest.

use std::fs;
use std::process::Command;

#[test]
fn preflight_parse_errors_do_not_echo_raw_argv_and_dleq_files_are_bounded() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-preflight");
    let secret = "super-secret-token-that-must-not-be-echoed";
    let out = Command::new(bin)
        .args(["btc-msc", secret])
        .output()
        .expect("run preflight");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains(secret), "parse error echoed argv: {err}");

    let dir = std::env::temp_dir().join(format!("dleq-bound-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("proof.bin");
    fs::write(&path, vec![0u8; 20_000]).unwrap();
    let z32 = "11".repeat(32);
    let z33 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string();
    let out = Command::new(bin)
        .args([
            "btc-msc",
            "--current-btc-height",
            "100",
            "--btc-sats",
            "100000",
            "--btc-csv-blocks",
            "144",
            "--btc-maker-internal-xonly",
            &z32,
            "--btc-maker-refund-xonly",
            &z32,
            "--adaptor-point",
            &z33,
            "--btc-refund-dest",
            "bc1qunused",
            "--omni-amount",
            "1",
            "--omni-taker-pubkey",
            &z33,
            "--omni-maker-pubkey",
            &z33,
            "--omni-preimage-hash",
            &z32,
            "--omni-refund-locktime",
            "500",
            "--omni-claim-dest",
            "1claim",
            "--omni-refund-dest",
            "1refund",
            "--btc-funding-confirmations",
            "1",
            "--dleq-proof",
            path.to_str().unwrap(),
        ])
        .output()
        .expect("run preflight dleq");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("refusing to read") || err.contains("bytes"),
        "oversized DLEQ file was not refused before read: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hold_before_claim_is_refused_outside_regtest() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let dir = std::env::temp_dir().join(format!("hold-signet-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut maker = Command::new(bin)
        .args([
            "maker-serve",
            "--bind",
            "127.0.0.1:18991",
            "--network",
            "signet",
            "--journal-dir",
            dir.to_str().unwrap(),
        ])
        .spawn()
        .expect("start signet maker");
    std::thread::sleep(std::time::Duration::from_millis(400));
    let out = Command::new(bin)
        .args([
            "taker-swap",
            "--maker",
            "127.0.0.1:18991",
            "--journal-dir",
            dir.join("taker").to_str().unwrap(),
            "--btc-rpc",
            "127.0.0.1:1",
            "--btc-auth",
            "u:p",
            "--btc-claim-dest-spk",
            "5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--xmr-rpc",
            "127.0.0.1:1",
            "--hold-before-claim",
        ])
        .output()
        .expect("run taker-swap");
    let _ = maker.kill();
    let _ = maker.wait();
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        err.contains("--hold-before-claim is refused outside regtest"),
        "signet hold was not refused: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}
