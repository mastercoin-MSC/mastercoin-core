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

use mastercoin_pqsb::{SecurityProfile, SegwitKeyMaterial, ThresholdSchedule};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const BIN: &str = env!("CARGO_BIN_EXE_mastercoin-pqsb");
const PHRASE: &str = "I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT";
const RECIPIENT_MAIN: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const CHANGE_MAIN: &str = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
const BECH32_MAIN: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const TAPROOT_MAIN: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const EXODUS_MAIN: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const RECIPIENT_TEST: &str = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H";
const CHANGE_TEST: &str = "2NFE7XhdtYsmHxYAPsUfu2VUQLzSrCmKoyQ";
const CHANGE_REGTEST: &str = "mrzKXEpXfEDHk7vFS3LBXVXoa4YXFcCkje";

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

/// Build a fictional funding transaction whose vout 0 pays `sats` to
/// the lock derived from the fixture seed on `network`/`schedule`.
/// Returns the display txid and raw hex for `--prev-txid` /
/// `--prev-tx-hex`, which both CLI spend paths require before the
/// one-time lock is burned.
fn funding_tx_hex(network: Network, schedule: ThresholdSchedule, sats: u64) -> (String, String) {
    let seed = [0x51u8; 32];
    let keys = SegwitKeyMaterial::from_seed_105(&seed, network).unwrap();
    let pub_lock = keys.public_lock(schedule).unwrap();
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0xCD; 32],
                vout: 0,
            },
            script_sig: vec![],
            sequence: 0xFFFF_FFFD,
            witness: vec![vec![0x30, 0x44, 0x01], vec![0x03; 33]],
        }],
        outputs: vec![TxOut {
            value: sats,
            script_pubkey: pub_lock.wrapper.script_pubkey,
        }],
        lock_time: 0,
    };
    let raw = hex::encode(&tx.serialize());
    let mut le = tx.txid_bytes();
    le.reverse();
    (hex::encode(&le), raw)
}

fn mainnet_funding(sats: u64) -> (String, String) {
    funding_tx_hex(
        Network::Mainnet,
        ThresholdSchedule::from_profile(SecurityProfile::Bits80),
        sats,
    )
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
    let (funding_txid, funding_raw) = mainnet_funding(100_000);
    vec![
        "spend-class-c".into(),
        "--seed-file".into(),
        write_seed_file(home),
        "--network".into(),
        "mainnet".into(),
        "--profile".into(),
        "bits80".into(),
        "--prev-txid".into(),
        funding_txid,
        "--prev-vout".into(),
        "0".into(),
        "--prev-sats".into(),
        "100000".into(),
        "--prev-tx-hex".into(),
        funding_raw,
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

/// Change `--prev-sats` together with the funding transaction that
/// proves it, so fee/dust/MAX_MONEY mutations still reach the guard
/// they mean to exercise instead of the prev-tx sats check.
fn set_prev_sats_mainnet(args: &mut Vec<String>, sats: &str) {
    let sats_u: u64 = sats.parse().expect("test prev-sats must parse");
    let (txid, raw) = mainnet_funding(sats_u);
    set_flag(args, "--prev-sats", sats);
    set_flag(args, "--prev-txid", &txid);
    set_flag(args, "--prev-tx-hex", &raw);
}

#[test]
fn guard_refusals_never_burn_then_replay_after_failed_grind_is_refused() {
    let home = uniq_home("refusals");
    let lock_addr = lock_info_mainnet_bits80(&home);

    // (a0) Missing prev-tx guard on mainnet: refused before burn
    // even with the full mainnet opt-in present.
    let mut args = valid_spend_args(&home);
    remove_flag_with_value(&mut args, "--prev-tx-hex");
    assert_refused(
        &run(&home, &args),
        "missing required --prev-tx-hex or --prev-tx-file",
    );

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
    set_prev_sats_mainnet(&mut args, "10000000");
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
    set_prev_sats_mainnet(&mut args, "10000");
    assert_refused(&run(&home, &args), "dust");

    // (n) Undersized --max-trials without the explicit override.
    let mut args = valid_spend_args(&home);
    remove_switch(&mut args, "--accept-undersized-max-trials");
    assert_refused(&run(&home, &args), "undersized");

    // (n2) Sub-minimum relay fee: 1 sat, and one sat below the
    // 1,250-sat floor. Both would burn-and-strand on
    // 'min relay fee not met' if they reached the grind.
    let mut args = valid_spend_args(&home);
    set_prev_sats_mainnet(&mut args, "95547"); // 546 + 95_000 + 1
    assert_refused(&run(&home, &args), "minimum relay fee");

    let mut args = valid_spend_args(&home);
    set_prev_sats_mainnet(&mut args, "96795"); // 546 + 95_000 + 1_249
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
fn max_payload_spend_at_old_fee_floor_refused_before_burn() {
    let home = uniq_home("max-payload-fee-floor");
    let _lock_addr = lock_info_mainnet_bits80(&home);

    // Regression (QA B-1): the largest Class C payload the CLI
    // accepts (76 bytes, framing to the full 83-byte OP_RETURN
    // script) grows this spend shape (both outputs P2PKH) to
    // 1,304 vB, so a fee at the old 1,250-sat floor (sized from
    // the 16-byte Gate 1 fixture) would pass the guard, burn the
    // one-time lock, and strand on 'min relay fee not met'. It
    // must refuse pre-burn instead. The payload is a decodable
    // AnyData payload (version 0, type 200, then filler) so the
    // refusal here is the fee floor, not payload validation.
    let max_payload_hex = format!("000000c8{}", "ab".repeat(72));
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--omni-payload-hex", &max_payload_hex);
    set_prev_sats_mainnet(&mut args, "96796"); // 546 + 95_000 + 1_250
    assert_refused(&run(&home, &args), "minimum relay fee");

    // One sat below this shape's size-derived floor also refuses.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--omni-payload-hex", &max_payload_hex);
    set_prev_sats_mainnet(&mut args, "96849"); // 546 + 95_000 + 1_303
    assert_refused(&run(&home, &args), "minimum relay fee");

    // Neither refusal burned the lock: a fully guarded attempt on
    // the same lock (16-byte fixture payload, fee 4,454 sats) still
    // reaches the grind, and its replay is then refused.
    let args = valid_spend_args(&home);
    assert_refused(&run(&home, &args), "grind failed (lock remains burned)");
    assert_refused(&run(&home, &args), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn over_max_money_mainnet_spend_refused_before_burn() {
    let home = uniq_home("over-max-money");
    let _lock_addr = lock_info_mainnet_bits80(&home);

    // Regression (QA F1): a 3,000,000,000,000,000-sat recipient
    // (above Bitcoin MAX_MONEY of 2,100,000,000,000,000 sats) with
    // a matching prevout and an in-bound fee used to pass every
    // guard check, burn the one-time lock, and produce a
    // transaction every node rejects. It must refuse pre-burn.
    let recipient_sats: u64 = 3_000_000_000_000_000;
    let prev_sats = (recipient_sats + 95_000 + 5_000).to_string();
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--recipient-sats", &recipient_sats.to_string());
    set_prev_sats_mainnet(&mut args, &prev_sats);
    assert_refused(&run(&home, &args), "MAX_MONEY");

    // The refusal did not burn the lock: a fully guarded attempt
    // on the same lock still reaches the grind, and its replay is
    // then refused.
    let args = valid_spend_args(&home);
    assert_refused(&run(&home, &args), "grind failed (lock remains burned)");
    assert_refused(&run(&home, &args), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn payload_change_and_grind_budget_refusals_never_burn() {
    let home = uniq_home("gemini-blockers");
    let _lock_addr = lock_info_mainnet_bits80(&home);

    // Empty Omni payload.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--omni-payload-hex", "");
    assert_refused(&run(&home, &args), "4-byte minimum");

    // 1-byte payload `00`.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--omni-payload-hex", "00");
    assert_refused(&run(&home, &args), "4-byte minimum");

    // 15-byte truncated Simple Send (the valid fixture payload
    // minus its last amount byte).
    let mut args = valid_spend_args(&home);
    set_flag(
        &mut args,
        "--omni-payload-hex",
        "000000000000000200000000989680",
    );
    assert_refused(&run(&home, &args), "does not decode");

    // Zero-property Simple Send (property 0, amount 0x98968000).
    let mut args = valid_spend_args(&home);
    set_flag(
        &mut args,
        "--omni-payload-hex",
        "00000000000000000000000098968000",
    );
    assert_refused(&run(&home, &args), "property_id 0");

    // Zero-amount Simple Send (property 2, amount 0).
    let mut args = valid_spend_args(&home);
    set_flag(
        &mut args,
        "--omni-payload-hex",
        "00000000000000020000000000000000",
    );
    assert_refused(&run(&home, &args), "amount 0");

    // Change output paying the recipient address itself.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--change", RECIPIENT_MAIN);
    assert_refused(&run(&home, &args), "change == recipient");

    // Low --mtp on bits88: 500000001 leaves only 2^31 candidates,
    // far below this budget. The undersized override is present
    // (as in every valid fixture attempt) and must not override
    // the nonce-space bound.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--profile", "bits88");
    set_flag(&mut args, "--mtp", "500000001");
    set_flag(&mut args, "--max-trials", "100000000000");
    assert_refused(&run(&home, &args), "nonce space");

    // --max-trials above the bits80 expected owner trials
    // (~2^28.7) but below the 20x mainnet floor, without the
    // explicit override.
    let mut args = valid_spend_args(&home);
    remove_switch(&mut args, "--accept-undersized-max-trials");
    set_flag(&mut args, "--max-trials", "1000000000");
    assert_refused(&run(&home, &args), "undersized");

    // None of the refusals above burned the lock: a fully guarded
    // attempt still reaches the grind, and its replay is then
    // refused as already used.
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

fn replace_seed_file_with_seed_hex(args: &mut Vec<String>) {
    let pos = args.iter().position(|a| a == "--seed-file").unwrap();
    args[pos] = "--seed-hex".into();
    args[pos + 1] = fixture_seed();
}

#[test]
fn seed_hex_mainnet_ban_cannot_be_bypassed_by_parser_differential() {
    let home = uniq_home("seed-hex-differential");

    // Attack 1 (lock-info switch interleaving): a valueless switch
    // placed between `--network` and `mainnet` must not desync the
    // seed guard from the real flag parse into accepting a mainnet
    // plaintext `--seed-hex` and creating a mainnet registry.
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--network".into(),
            "--create-lock-registry".into(),
            "mainnet".into(),
            "--seed-hex".into(),
            fixture_seed(),
            "--profile".into(),
            "bits80".into(),
        ],
    );
    assert_refused(&out, "must be followed by a value");
    assert!(
        !home.join(".mastercoin-pqsb").exists(),
        "parser-differential attack must not create a lock registry"
    );

    // A duplicated valueless switch is refused, not silently folded.
    let out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--create-lock-registry".into(),
            "--seed-hex".into(),
            fixture_seed(),
            "--network".into(),
            "regtest".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert_refused(&out, "duplicate flag '--create-lock-registry'");
    assert!(!home.join(".mastercoin-pqsb").exists());

    let _ = lock_info_mainnet_bits80(&home);

    // Attack 2 (spend switch interleaving): `--enable-mainnet`
    // between `--network` and `mainnet` with a plaintext seed.
    let mut args = valid_spend_args(&home);
    replace_seed_file_with_seed_hex(&mut args);
    remove_switch(&mut args, "--enable-mainnet");
    let net_pos = args.iter().position(|a| a == "--network").unwrap();
    args.insert(net_pos + 1, "--enable-mainnet".into());
    assert_refused(&run(&home, &args), "must be followed by a value");

    // Attack 3 (value-position collision): `--network` supplied as
    // the *value* of `--hit-out` must not shadow the real
    // `--network mainnet` pair for the seed guard.
    let mut args = valid_spend_args(&home);
    replace_seed_file_with_seed_hex(&mut args);
    set_flag(&mut args, "--hit-out", "--network");
    assert_refused(&run(&home, &args), "must be followed by a value");

    // Attack 4 (seed flag in value position): `--seed-hex` supplied
    // as the value of `--hit-out` on an otherwise seed-file mainnet
    // spend is refused as a flag-like value, not misread as a second
    // seed source that scrubs a neighbouring token.
    let mut args = valid_spend_args(&home);
    set_flag(&mut args, "--hit-out", "--seed-hex");
    assert_refused(&run(&home, &args), "must be followed by a value");

    // None of the attacks burned the lock: a fully guarded attempt
    // still reaches the grind (failing only on --max-trials 0), and
    // its replay is then refused as already used.
    let args = valid_spend_args(&home);
    assert_refused(&run(&home, &args), "grind failed (lock remains burned)");
    assert_refused(&run(&home, &args), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

fn lock_info_regtest_rehearsal(home: &PathBuf) -> PathBuf {
    let out = run(
        home,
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
    let text = stdout(&out);
    let marker = "\"lock_registry_path\": \"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    PathBuf::from(text[start..end].replace("\\\\", "\\"))
}

fn regtest_spend_args(hit_out: &str) -> Vec<String> {
    let (funding_txid, funding_raw) = funding_tx_hex(
        Network::Regtest,
        ThresholdSchedule::rehearsal_56(),
        100_000,
    );
    vec![
        "spend-class-c".into(),
        "--seed-hex".into(),
        fixture_seed(),
        "--network".into(),
        "regtest".into(),
        "--profile".into(),
        "rehearsal56".into(),
        "--prev-txid".into(),
        funding_txid,
        "--prev-vout".into(),
        "0".into(),
        "--prev-sats".into(),
        "100000".into(),
        "--prev-tx-hex".into(),
        funding_raw,
        "--recipient".into(),
        RECIPIENT_TEST.into(),
        "--recipient-sats".into(),
        "546".into(),
        "--change".into(),
        CHANGE_REGTEST.into(),
        "--change-sats".into(),
        "95000".into(),
        "--omni-payload-hex".into(),
        "00000000000000020000000098968000".into(),
        "--mtp".into(),
        "1796000000".into(),
        "--max-trials".into(),
        "100000".into(),
        "--hit-out".into(),
        hit_out.into(),
    ]
}

#[test]
fn hit_out_attacks_refused_before_burn_then_valid_regtest_spend_succeeds() {
    let home = uniq_home("hit-out-attacks");
    let registry_path = lock_info_regtest_rehearsal(&home);
    let registry_before = std::fs::read(&registry_path).unwrap();
    let seed_file = write_seed_file(&home);
    let seed_before = std::fs::read(&seed_file).unwrap();

    // Attack 1: a character device passes a bare open() but cannot
    // be rewound/truncated/fsynced after the grind. It must be
    // refused as not-a-regular-file before the burn, not strand the
    // one-time lock after it.
    let device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    assert_refused(&run(&home, &regtest_spend_args(device)), "not a regular file");

    // Attack 2: a directory as --hit-out.
    let dir_arg = home.display().to_string();
    assert_refused(&run(&home, &regtest_spend_args(&dir_arg)), "--hit-out");

    // Attack 3: --hit-out aliasing the lock's own WAL registry would
    // truncate/overwrite the single-use state after the burn.
    let registry_arg = registry_path.display().to_string();
    assert_refused(&run(&home, &regtest_spend_args(&registry_arg)), "lock registry");
    assert_eq!(
        std::fs::read(&registry_path).unwrap(),
        registry_before,
        "refused --hit-out collision must not touch the lock registry"
    );

    // Attack 4: --hit-out aliasing the --seed-file would destroy the
    // only copy of the seed after the burn.
    let mut args = regtest_spend_args(&seed_file);
    let pos = args.iter().position(|a| a == "--seed-hex").unwrap();
    args[pos] = "--seed-file".into();
    args[pos + 1] = seed_file.clone();
    assert_refused(&run(&home, &args), "--seed-file");
    assert_eq!(
        std::fs::read(&seed_file).unwrap(),
        seed_before,
        "refused --hit-out collision must not touch the seed file"
    );
    assert_eq!(std::fs::read(&registry_path).unwrap(), registry_before);

    // None of the attacks burned the lock: a valid rehearsal spend
    // grinds, assembles, persists the hit record (including the
    // finalized tx hex), and emits the transaction.
    let hit_path = home.join("pqsb-hit.json");
    let args = regtest_spend_args(&hit_path.display().to_string());
    let out = run(&home, &args);
    assert!(out.status.success(), "valid regtest spend failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("\"tx_hex\": \""), "got: {text}");
    let hit_text = std::fs::read_to_string(&hit_path).unwrap();
    assert!(hit_text.contains("\"tx_hex\""), "hit record: {hit_text}");
    // The persisted tx hex is the one emitted on stdout.
    let marker = "\"tx_hex\": \"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    assert!(hit_text.contains(&text[start..end]), "hit record: {hit_text}");

    // The valid spend did burn the lock: replay is refused.
    assert_refused(&run(&home, &args), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}
