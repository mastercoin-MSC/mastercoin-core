//! CLI-level negative tests for the guarded mainnet enable (issue #65;
//! `doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md` section 4).
//!
//! These tests run the real `mastercoin-pqsb` binary against a
//! *fictional* mainnet-shaped prevout with the public fixture seed.
//! Nothing can broadcast: the CLI only builds hex, the prevout does
//! not exist on any chain, and every "valid" attempt here uses
//! `--max-trials 0`, so the grind fails immediately after the burn.
//! That is the point — it lets the suite prove, in order:
//!
//! 1. every guard refusal happens *before* the burn (the lock is
//!    still spendable afterwards);
//! 2. a fully guarded attempt reaches the grind and burns the lock;
//! 3. any replay after that failed attempt is refused as
//!    already-used, even with a different recipient.

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_mastercoin-pqsb");
const PHRASE: &str = "I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT";
const RECIPIENT_MAIN: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const CHANGE_MAIN: &str = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
const BECH32_MAIN: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const TAPROOT_MAIN: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const EXODUS_MAIN: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const RECIPIENT_TEST: &str = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H";
const CHANGE_TEST: &str = "2NFE7XhdtYsmHxYAPsUfu2VUQLzSrCmKoyQ";

fn uniq_home(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mastercoin-pqsb-mainnet-guard-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(home: &PathBuf, args: &[String]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .output()
        .expect("failed to run mastercoin-pqsb")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn assert_refused(out: &Output, needle: &str) {
    assert!(
        !out.status.success(),
        "expected refusal mentioning '{needle}', got success: {}",
        stdout(out)
    );
    let err = stderr(out);
    assert!(
        err.contains(needle),
        "expected stderr to mention '{needle}', got: {err}"
    );
}

fn fixture_seed() -> String {
    "51".repeat(32)
}

/// Mainnet seed material may only arrive via `--seed-file`
/// (`--seed-hex` is refused on mainnet), so the mainnet helpers
/// write the public fixture seed to a file under the test HOME.
fn write_seed_file(home: &PathBuf) -> String {
    let path = home.join("pqsb-seed.hex");
    std::fs::write(&path, format!("{}\n", fixture_seed())).unwrap();
    path.display().to_string()
}

fn lock_info_mainnet_bits80(home: &PathBuf) -> String {
    let out = run(
        home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-file".into(),
            write_seed_file(home),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "bits80".into(),
        ],
    );
    assert!(out.status.success(), "lock-info failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("\"p2sh_address\": \"3"), "got: {text}");
    assert!(text.contains("\"witness_script_len\": 2526"), "got: {text}");
    assert!(text.contains("\"is_rehearsal\": false"), "got: {text}");
    let marker = "\"p2sh_address\": \"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    text[start..end].to_string()
}

/// A fully guarded mainnet spend attempt (fictional prevout,
/// `--max-trials 0` plus the explicit undersized override, so a
/// *passing* guard fails at the grind stage).
fn valid_spend_args(home: &PathBuf) -> Vec<String> {
    vec![
        "spend-class-c".into(),
        "--seed-file".into(),
        write_seed_file(home),
        "--network".into(),
        "mainnet".into(),
        "--profile".into(),
        "bits80".into(),
        "--prev-txid".into(),
        "11".repeat(32),
        "--prev-vout".into(),
        "0".into(),
        "--prev-sats".into(),
        "100000".into(),
        "--recipient".into(),
        RECIPIENT_MAIN.into(),
        "--recipient-sats".into(),
        "546".into(),
        "--change".into(),
        CHANGE_MAIN.into(),
        "--change-sats".into(),
        "95000".into(),
        "--omni-payload-hex".into(),
        "00000000000000020000000098968000".into(),
        "--mtp".into(),
        "1796000000".into(),
        "--max-trials".into(),
        "0".into(),
        "--hit-out".into(),
        home.join("pqsb-hit.json").display().to_string(),
        "--enable-mainnet".into(),
        "--accept-undersized-max-trials".into(),
        "--mainnet-confirmation".into(),
        PHRASE.into(),
    ]
}

fn set_flag(args: &mut Vec<String>, flag: &str, value: &str) {
    let pos = args
        .iter()
        .position(|a| a == flag)
        .unwrap_or_else(|| panic!("flag {flag} not present"));
    args[pos + 1] = value.to_string();
}

fn remove_flag_with_value(args: &mut Vec<String>, flag: &str) {
    let pos = args
        .iter()
        .position(|a| a == flag)
        .unwrap_or_else(|| panic!("flag {flag} not present"));
    args.drain(pos..=pos + 1);
}

fn remove_switch(args: &mut Vec<String>, flag: &str) {
    args.retain(|a| a != flag);
}

#[test]
fn guard_refusals_never_burn_then_replay_after_failed_grind_is_refused() {
    let home = uniq_home("refusals");
    let lock_addr = lock_info_mainnet_bits80(&home);

    // (a) No explicit opt-in flag: refused by default.
    let mut args = valid_spend_args(&home);
    remove_switch(&mut args, "--enable-mainnet");
    assert_refused(&run(&home, &args), "refused by default");

    // (b) Opt-in without the typed confirmation.
    let mut args = valid_spend_args(&home);
    remove_flag_with_value(&mut args, "--mainnet-confirmation");
    assert_refused(&run(&home, &args), "requires --mainnet-confirmation");

    // (c) Wrong confirmation phrase.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--mainnet-confirmation", "YES-REALLY");
    assert_refused(&run(&home, &args), "does not match");

    // (d) Rehearsal profile on mainnet, even fully opted in.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--profile", "rehearsal56");
    assert_refused(&run(&home, &args), "rehearsal");

    // (e-g) Non-classical recipients: bech32, Taproot, Exodus.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient", BECH32_MAIN);
    assert_refused(&run(&home, &args), "invalid classical address");

    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient", TAPROOT_MAIN);
    assert_refused(&run(&home, &args), "invalid classical address");

    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient", EXODUS_MAIN);
    assert_refused(&run(&home, &args), "Exodus");

    // (h) Non-classical change.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--change", BECH32_MAIN);
    assert_refused(&run(&home, &args), "invalid classical address");

    // (i) Insane fee (prevout mostly miner fee).
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--prev-sats", "10000000");
    assert_refused(&run(&home, &args), "sanity bound");

    // (j) Mainnet opt-in material on a non-mainnet spend.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--network", "testnet");
    set_flag(&mut args, "--profile", "rehearsal56");
    set_flag(&mut args, "--recipient", RECIPIENT_TEST);
    set_flag(&mut args, "--change", CHANGE_TEST);
    assert_refused(&run(&home, &args), "non-mainnet");

    // (k) Self-recipient: recipient is the lock's own retiring P2SH.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient", &lock_addr);
    assert_refused(&run(&home, &args), "lock itself");

    // (l) Self-change: change pays back into the retiring lock.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--change", &lock_addr);
    assert_refused(&run(&home, &args), "lock itself");

    // (m) Sub-dust recipient and change.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient-sats", "545");
    assert_refused(&run(&home, &args), "dust");

    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--change-sats", "545");
    set_flag(&mut args, "--prev-sats", "10000");
    assert_refused(&run(&home, &args), "dust");

    // (n) Undersized --max-trials without the explicit override.
    let mut args = valid_spend_args(&home);
    remove_switch(&mut args, "--accept-undersized-max-trials");
    assert_refused(&run(&home, &args), "undersized");

    // (n2) Sub-minimum relay fee: 1 sat, and one sat below the
    // 1,250-sat floor. Both would burn-and-strand on
    // 'min relay fee not met' if they reached the grind.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--prev-sats", "95547"); // 546 + 95_000 + 1
    assert_refused(&run(&home, &args), "minimum relay fee");

    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--prev-sats", "96795"); // 546 + 95_000 + 1_249
    assert_refused(&run(&home, &args), "minimum relay fee");

    // (n3) Mainnet seed on the command line: --seed-hex is refused
    // on mainnet, before any burn.
    let mut args = valid_spend_args(&home);
    let pos = args.iter().position(|a| a == "--seed-file").unwrap();
    args[pos] = "--seed-hex".into();
    args[pos + 1] = fixture_seed();
    assert_refused(&run(&home, &args), "--seed-hex is refused on mainnet");

    // (o) Duplicate --enable-mainnet switch.
    let mut args = valid_spend_args(&home);
    args.push("--enable-mainnet".into());
    assert_refused(&run(&home, &args), "duplicate flag '--enable-mainnet'");

    // None of the refusals above may have burned the lock: a fully
    // guarded attempt must still reach the grind stage (and only
    // fail there because --max-trials is 0).
    let args = valid_spend_args(&home);
    assert_refused(&run(&home, &args), "grind failed (lock remains burned)");

    // Replay after the failed (but lock-burning) attempt: refused.
    assert_refused(&run(&home, &args), "already used or burned");

    // Replay with a redirected recipient is still replay: refused.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient", CHANGE_MAIN);
    set_flag(&mut args, "--change", RECIPIENT_MAIN);
    assert_refused(&run(&home, &args), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn missing_lock_registry_refuses_mainnet_spend_without_creating_one() {
    let home = uniq_home("missing-registry");
    // No lock-info --create-lock-registry was ever run under this HOME.
    let args = valid_spend_args(&home);
    assert_refused(&run(&home, &args), "does not exist");

    // The refused spend must not have created (let alone burned) a
    // registry: creating the lock now and retrying must reach the
    // grind stage, exactly like a first attempt.
    let registry_dir = home.join(".mastercoin-pqsb");
    let registry_files = std::fs::read_dir(&registry_dir).map(|mut d| d.next().is_some());
    assert!(
        matches!(registry_files, Err(_) | Ok(false)),
        "spend path created a lock registry"
    );
    let _ = lock_info_mainnet_bits80(&home);
    assert_refused(&run(&home, &args), "grind failed (lock remains burned)");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn lock_self_recipient_and_change_refused_before_burn() {
    let home = uniq_home("lock-self");
    let lock_addr = lock_info_mainnet_bits80(&home);

    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient", &lock_addr);
    assert_refused(&run(&home, &args), "lock itself");

    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--change", &lock_addr);
    assert_refused(&run(&home, &args), "lock itself");

    // Neither self-pay refusal burned the lock: a valid guarded
    // attempt on the same lock still reaches the grind.
    let args = valid_spend_args(&home);
    assert_refused(&run(&home, &args), "grind failed (lock remains burned)");
    assert_refused(&run(&home, &args), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn lock_info_mainnet_rehearsal_refused_before_registry_created() {
    let home = uniq_home("lock-info-rehearsal");
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-file".into(),
            write_seed_file(&home),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert_refused(&out, "rehearsal");
    assert!(
        !home.join(".mastercoin-pqsb").exists(),
        "refused lock-info must not create a lock registry"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn grind_bench_measures_without_registry_burn_or_broadcast() {
    let home = uniq_home("bench");
    let out = run(
        &home,
        &[
            "grind-bench".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--trials".into(),
            "50".into(),
        ],
    );
    assert!(out.status.success(), "grind-bench failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("\"bench_only\": true"), "got: {text}");
    assert!(text.contains("\"lock_burned\": false"), "got: {text}");
    assert!(text.contains("\"broadcast\": false"), "got: {text}");
    assert!(text.contains("\"trials_per_sec\""), "got: {text}");
    // The bench creates no registry and burns nothing.
    assert!(
        !home.join(".mastercoin-pqsb").exists(),
        "grind-bench must not create a lock registry"
    );

    let out = run(
        &home,
        &[
            "grind-bench".into(),
            "--profile".into(),
            "bits80".into(),
            "--trials".into(),
            "10".into(),
        ],
    );
    assert!(out.status.success(), "grind-bench failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("\"profile\": \"bits80\""), "got: {text}");
    assert!(text.contains("\"log2_expected_owner_trials\": 28."), "got: {text}");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn mainnet_seed_hex_refused_before_registry_and_off_mainnet_seed_hex_still_works() {
    let home = uniq_home("seed-hex-mainnet");
    // Attack: a mainnet seed passed on argv is exposed in process
    // listings and shell history, so lock creation must refuse it
    // before creating any registry.
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-hex".into(),
            fixture_seed(),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "bits80".into(),
        ],
    );
    assert_refused(&out, "--seed-hex is refused on mainnet");
    assert!(
        !home.join(".mastercoin-pqsb").exists(),
        "refused mainnet --seed-hex lock-info must not create a lock registry"
    );

    // A missing --seed-file fails closed too.
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-file".into(),
            home.join("no-such-seed.hex").display().to_string(),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "bits80".into(),
        ],
    );
    assert_refused(&out, "cannot open --seed-file");
    assert!(!home.join(".mastercoin-pqsb").exists());

    // Both seed sources together are refused, not silently resolved.
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--seed-file".into(),
            write_seed_file(&home),
            "--seed-hex".into(),
            fixture_seed(),
            "--network".into(),
            "regtest".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert_refused(&out, "only one of --seed-file or --seed-hex");

    // Off mainnet, the fixture --seed-hex path remains available.
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-hex".into(),
            fixture_seed(),
            "--network".into(),
            "regtest".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert!(out.status.success(), "regtest lock-info failed: {}", stderr(&out));

    let _ = std::fs::remove_dir_all(&home);
}
