//! Integration and CLI subprocess E2E tests for pure BTC-only PQSB-SegWit spends (`spend-btc`, #65).

use std::path::PathBuf;
use std::process::{Command, Output};

use mastercoin_pqsb::template::count_op_return_outputs;
use mastercoin_pqsb::{
    build_btc_template, finalize_segwit_btc_spend, grind_segwit_transaction,
    validate_btc_recipient_address, validate_btc_recipient_script, validate_mainnet_btc_spend,
    verify_segwit_spend, BtcTemplateArgs, MainnetSpendRequest, OneTimeLock, PqsbParams,
    SecurityProfile, SegwitKeyMaterial, SegwitProver, ThresholdSchedule,
    MAINNET_CONFIRMATION_PHRASE,
};
use mastercoin_wire::hex;
use mastercoin_wire::script::p2pkh_script_pubkey;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, MAX_MONEY_SATS};
use mastercoin_wire::Network;

const BIN: &str = env!("CARGO_BIN_EXE_mastercoin-pqsb");
const MTP: u32 = 1_796_000_000;

const MAINNET_P2SH: &str = "33STxtCwHspqCu1nNyjGQKxmxaHH9mut9q";
const MAINNET_P2WPKH: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const MAINNET_P2TR: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
const MAINNET_EXODUS: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";

const SIGNET_P2WPKH: &str = "tb1q3m8fa9zgkvwyh6lvzmc6zr0ehgslzggwacftgh";
const SIGNET_P2TR: &str = "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47zagq";
const REGTEST_P2WPKH: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const REGTEST_CHANGE_P2PKH: &str = "mrzKXEpXfEDHk7vFS3LBXVXoa4YXFcCkje";
const TESTNET_EXODUS: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

fn uniq_home(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mastercoin-pqsb-spend-btc-{tag}-{}-{nanos}",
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

fn write_seed_file(home: &PathBuf, byte_hex: &str) -> String {
    let path = home.join("pqsb-seed.hex");
    std::fs::write(&path, format!("{}\n", byte_hex.repeat(32))).unwrap();
    path.display().to_string()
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

/// Build a fictional funding transaction whose vout 0 pays `sats` to the
/// lock derived from `seed`/`network`/`schedule`. Returns the display
/// txid and raw hex for `--prev-txid` / `--prev-tx-hex`, which both CLI
/// spend paths now require before burning the lock.
fn funding_tx_hex(
    seed: &[u8; 32],
    network: Network,
    schedule: ThresholdSchedule,
    sats: u64,
) -> (String, String) {
    let keys = SegwitKeyMaterial::from_seed_105(seed, network).unwrap();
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

#[test]
fn pure_btc_pqsb_rehearsal_end_to_end_p2wpkh_and_zero_op_return() {
    let seed = [0x42u8; 32];
    let keys = SegwitKeyMaterial::from_seed_105(&seed, Network::Testnet).unwrap();
    let schedule = ThresholdSchedule::rehearsal_56();
    let prover = SegwitProver::new(keys, schedule).unwrap();
    let pub_lock = prover.public_lock().unwrap();

    // Signet / Testnet Bech32 P2WPKH recipient (pure BTC — not restricted to P2PKH/P2SH).
    let recipient_spk = validate_btc_recipient_address(SIGNET_P2WPKH, Network::Testnet)
        .expect("valid signet/testnet P2WPKH address");

    let template = build_btc_template(
        &BtcTemplateArgs {
            lock_prevout: OutPoint {
                txid: [0x11; 32],
                vout: 0,
            },
            wrapper: pub_lock.wrapper.clone(),
            recipient_script_pubkey: recipient_spk.clone(),
            recipient_value_sats: 6_500,
            change: None,
        },
        MTP,
    )
    .expect("build pure BTC template");

    assert_eq!(count_op_return_outputs(&template), 0);
    assert_eq!(template.outputs.len(), 1);
    assert_eq!(template.outputs[0].script_pubkey, recipient_spk);
    assert_eq!(template.outputs[0].value, 6_500);

    let hit = grind_segwit_transaction(
        &template,
        0,
        &pub_lock.witness_script,
        10_000,
        &prover,
        MTP,
        100_000,
    )
    .expect("rehearsal56 grind should find hit");

    let mut lock =
        OneTimeLock::new(PqsbParams::new(SecurityProfile::Bits80, Network::Testnet).unwrap());
    let witness = prover
        .prove_and_assemble_with_lock(&mut lock, &hit.digests)
        .expect("prove witness");
    assert!(verify_segwit_spend(&pub_lock, &hit.digests, &witness).unwrap());

    let tx = finalize_segwit_btc_spend(&hit, &witness, &pub_lock.witness_script)
        .expect("finalize pure BTC spend");
    assert_eq!(count_op_return_outputs(&tx), 0);
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(tx.inputs.len(), 1);
    assert_eq!(tx.inputs[0].witness.len(), 45); // 44 witness items + witnessScript
}

#[test]
fn witness_hrp_isolation_and_exodus_burn_rejection() {
    // Witness HRPs (`bc`, `tb`, `bcrt`) must match the exact active network:
    // Regtest `bcrt1` MUST fail under `Network::Testnet` (Signet/Testnet) and `Network::Mainnet`,
    // and Signet/Testnet `tb1` MUST fail under `Network::Regtest` and `Network::Mainnet`.
    assert!(validate_btc_recipient_address(REGTEST_P2WPKH, Network::Regtest).is_ok());
    assert!(validate_btc_recipient_address(REGTEST_P2WPKH, Network::Testnet).is_err());
    assert!(validate_btc_recipient_address(REGTEST_P2WPKH, Network::Mainnet).is_err());

    assert!(validate_btc_recipient_address(SIGNET_P2WPKH, Network::Testnet).is_ok());
    assert!(validate_btc_recipient_address(SIGNET_P2WPKH, Network::Regtest).is_err());
    assert!(validate_btc_recipient_address(SIGNET_P2WPKH, Network::Mainnet).is_err());

    assert!(validate_btc_recipient_address(SIGNET_P2TR, Network::Testnet).is_ok());
    assert!(validate_btc_recipient_address(SIGNET_P2TR, Network::Regtest).is_err());

    assert!(validate_btc_recipient_address(MAINNET_P2WPKH, Network::Mainnet).is_ok());
    assert!(validate_btc_recipient_address(MAINNET_P2WPKH, Network::Testnet).is_err());
    assert!(validate_btc_recipient_address(MAINNET_P2WPKH, Network::Regtest).is_err());

    // Classical Base58 continues to share 0x6f/0xc4 between Testnet/Signet and Regtest only.
    assert!(validate_btc_recipient_address(REGTEST_CHANGE_P2PKH, Network::Regtest).is_ok());
    assert!(validate_btc_recipient_address(REGTEST_CHANGE_P2PKH, Network::Testnet).is_ok());
    assert!(validate_btc_recipient_address(REGTEST_CHANGE_P2PKH, Network::Mainnet).is_err());

    // Unspendable Mastercoin Exodus burn addresses and raw scriptPubKeys are always refused.
    assert!(validate_btc_recipient_address(MAINNET_EXODUS, Network::Mainnet).is_err());
    assert!(validate_btc_recipient_address(TESTNET_EXODUS, Network::Testnet).is_err());
    assert!(validate_btc_recipient_address(TESTNET_EXODUS, Network::Regtest).is_err());

    let exodus_main_spk = p2pkh_script_pubkey(&[
        0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb,
        0x2b, 0x23, 0x39, 0xd2, 0x42,
    ]);
    let exodus_test_spk = p2pkh_script_pubkey(&[
        0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a,
        0x93, 0x62, 0xef, 0x18, 0xe5,
    ]);
    assert!(validate_btc_recipient_script(&exodus_main_spk).is_err());
    assert!(validate_btc_recipient_script(&exodus_test_spk).is_err());
}

#[test]
fn mainnet_btc_guard_enforces_safety_and_accepts_bech32_p2sh_p2tr() {
    let p2sh_spk =
        validate_btc_recipient_address(MAINNET_P2SH, Network::Mainnet).expect("valid mainnet P2SH");
    let p2tr_spk =
        validate_btc_recipient_address(MAINNET_P2TR, Network::Mainnet).expect("valid mainnet P2TR");
    let exodus_main_spk = p2pkh_script_pubkey(&[
        0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb,
        0x2b, 0x23, 0x39, 0xd2, 0x42,
    ]);

    let schedule = ThresholdSchedule::from_profile(SecurityProfile::Bits80);

    // Refused without --enable-mainnet.
    let mut req = MainnetSpendRequest {
        network: Network::Mainnet,
        schedule,
        enable_mainnet: false,
        confirmation: Some(MAINNET_CONFIRMATION_PHRASE),
        recipient_script_pubkey: &p2sh_spk,
        change_script_pubkey: None,
        lock_script_pubkey: None,
        omni_payload: None,
        prev_sats: 10_000,
        recipient_sats: 6_500,
        change_sats: 0,
        max_trials: Some(10_000_000_000),
        accept_undersized_max_trials: false,
        mtp: Some(MTP),
    };
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());

    // Valid bits80 mainnet pure BTC spend to P2SH and P2TR succeeds.
    req.enable_mainnet = true;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_ok());

    req.recipient_script_pubkey = &p2tr_spk;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_ok());

    // Exodus burn scriptPubKey is refused on mainnet as recipient or change.
    req.recipient_script_pubkey = &exodus_main_spk;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());
    req.recipient_script_pubkey = &p2tr_spk;
    req.change_script_pubkey = Some(&exodus_main_spk);
    req.change_sats = 1_000;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());
    req.change_script_pubkey = None;
    req.change_sats = 0;

    // Refused if fee is below MAINNET_MIN_FEE_SATS (1,250 sats).
    req.recipient_sats = 8_751; // fee = 1,249 sats
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());
    req.recipient_sats = 8_750; // fee = 1,250 sats
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_ok());

    // Refused if rehearsal profile is passed on mainnet.
    req.recipient_sats = 6_500;
    req.schedule = ThresholdSchedule::rehearsal_56();
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());
}

#[test]
fn cli_spend_btc_mainnet_and_cross_network_refusals_never_burn_then_burn_and_reject_replay() {
    let home = uniq_home("cli-mainnet-guard");
    let seed_file = write_seed_file(&home, "71");

    let lock_out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-file".into(),
            seed_file.clone(),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "bits80".into(),
        ],
    );
    assert!(lock_out.status.success(), "{}", stderr(&lock_out));
    let lock_text = stdout(&lock_out);
    let marker = "\"p2sh_address\": \"";
    let start = lock_text.find(marker).unwrap() + marker.len();
    let end = lock_text[start..].find('"').unwrap() + start;
    let lock_addr = lock_text[start..end].to_string();

    let (funding_txid, funding_raw) = funding_tx_hex(
        &[0x71; 32],
        Network::Mainnet,
        ThresholdSchedule::from_profile(SecurityProfile::Bits80),
        50_000,
    );
    let base_args = || -> Vec<String> {
        vec![
            "spend-btc".into(),
            "--seed-file".into(),
            seed_file.clone(),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "bits80".into(),
            "--prev-txid".into(),
            funding_txid.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-hex".into(),
            funding_raw.clone(),
            "--recipient".into(),
            MAINNET_P2TR.into(),
            "--recipient-sats".into(),
            "30000".into(),
            "--change".into(),
            MAINNET_P2WPKH.into(),
            "--change-sats".into(),
            "15000".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "0".into(),
            "--hit-out".into(),
            home.join("hit.json").display().to_string(),
            "--enable-mainnet".into(),
            "--accept-undersized-max-trials".into(),
            "--mainnet-confirmation".into(),
            MAINNET_CONFIRMATION_PHRASE.into(),
        ]
    };

    // (0) Missing prev-tx guard on mainnet: refused before burn even
    // with the full mainnet opt-in present.
    let mut a = base_args();
    remove_flag_with_value(&mut a, "--prev-tx-hex");
    assert_refused(
        &run(&home, &a),
        "missing required --prev-tx-hex or --prev-tx-file",
    );

    // (1) Missing --enable-mainnet
    let mut a = base_args();
    remove_switch(&mut a, "--enable-mainnet");
    assert_refused(&run(&home, &a), "refused by default");

    // (2) Wrong confirmation phrase
    let mut a = base_args();
    set_flag(&mut a, "--mainnet-confirmation", "WRONG");
    assert_refused(&run(&home, &a), "does not match");

    // (3) Rehearsal profile on mainnet
    let mut a = base_args();
    set_flag(&mut a, "--profile", "rehearsal56");
    assert_refused(&run(&home, &a), "rehearsal");

    // (4) --seed-hex refused on mainnet
    let mut a = base_args();
    remove_flag_with_value(&mut a, "--seed-file");
    a.push("--seed-hex".into());
    a.push("71".repeat(32));
    assert_refused(&run(&home, &a), "--seed-hex is refused on mainnet");

    // (5) Exodus burn destination refused as recipient and as change
    let mut a = base_args();
    set_flag(&mut a, "--recipient", MAINNET_EXODUS);
    assert_refused(&run(&home, &a), "Exodus");
    let mut a = base_args();
    set_flag(&mut a, "--change", MAINNET_EXODUS);
    assert_refused(&run(&home, &a), "Exodus");

    // (6) Cross-network Signet/Regtest Bech32 addresses refused on mainnet
    let mut a = base_args();
    set_flag(&mut a, "--recipient", SIGNET_P2WPKH);
    assert_refused(&run(&home, &a), "network mismatch");
    let mut a = base_args();
    set_flag(&mut a, "--recipient", REGTEST_P2WPKH);
    assert_refused(&run(&home, &a), "network mismatch");

    // (7) Self-lock retirement refusal on recipient and change (pre-burn!)
    let mut a = base_args();
    set_flag(&mut a, "--recipient", &lock_addr);
    assert_refused(&run(&home, &a), "retiring one-time PQSB lock");
    let mut a = base_args();
    set_flag(&mut a, "--change", &lock_addr);
    assert_refused(&run(&home, &a), "retiring one-time PQSB lock");

    // (8) change == recipient refused
    let mut a = base_args();
    set_flag(&mut a, "--change", MAINNET_P2TR);
    assert_refused(&run(&home, &a), "matches recipient");

    // (9) Sub-dust (< 546) and sub-relay-fee (< 1,250) and over-MAX_MONEY refused
    let mut a = base_args();
    set_flag(&mut a, "--recipient-sats", "545");
    set_flag(&mut a, "--change-sats", "44455");
    assert_refused(&run(&home, &a), "dust");

    let mut a = base_args();
    set_flag(&mut a, "--recipient-sats", "33751"); // fee = 1,249
    assert_refused(&run(&home, &a), "minimum relay-fee floor");

    let mut a = base_args();
    set_flag(&mut a, "--prev-sats", &(MAX_MONEY_SATS + 1).to_string());
    let (big_txid, big_raw) = funding_tx_hex(
        &[0x71; 32],
        Network::Mainnet,
        ThresholdSchedule::from_profile(SecurityProfile::Bits80),
        MAX_MONEY_SATS + 1,
    );
    set_flag(&mut a, "--prev-txid", &big_txid);
    set_flag(&mut a, "--prev-tx-hex", &big_raw);
    assert_refused(&run(&home, &a), "MAX_MONEY");

    // (10) --hit-out aliasing --seed-file or character device refused pre-burn
    let mut a = base_args();
    set_flag(&mut a, "--hit-out", &seed_file);
    assert_refused(&run(&home, &a), "--seed-file");

    let dev_null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut a = base_args();
    set_flag(&mut a, "--hit-out", dev_null);
    assert_refused(&run(&home, &a), "not a regular file");

    // (11) Undersized --max-trials without explicit override refused pre-burn
    let mut a = base_args();
    remove_switch(&mut a, "--accept-undersized-max-trials");
    set_flag(&mut a, "--max-trials", "100000");
    assert_refused(&run(&home, &a), "20x expected owner trials");

    // (12) Uncoverable grind nonce space from --mtp refused even WITH --accept-undersized-max-trials
    let mut a = base_args();
    set_flag(&mut a, "--mtp", "500000001");
    set_flag(&mut a, "--max-trials", "2147483649");
    assert_refused(&run(&home, &a), "nonce space");

    // Every single refusal above happened BEFORE burn: a valid guarded call
    // with --max-trials 0 now reaches the grind stage and burns the lock!
    let burn_out = run(&home, &base_args());
    assert_refused(&burn_out, "grind failed (lock remains burned)");

    // Replay after failed grind is refused as already used or burned.
    let replay_out = run(&home, &base_args());
    assert_refused(&replay_out, "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn cli_spend_btc_signet_and_regtest_end_to_end_and_hrp_cross_wire_refusal() {
    let home = uniq_home("cli-e2e");
    let seed_signet = "72".repeat(32);

    let lock_out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-hex".into(),
            seed_signet.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert!(lock_out.status.success(), "{}", stderr(&lock_out));

    let (funding_txid, funding_raw) = funding_tx_hex(
        &[0x72; 32],
        Network::Testnet,
        ThresholdSchedule::rehearsal_56(),
        50_000,
    );
    let hit_path = home.join("signet-btc-hit.json");

    // Regression ([BLOCKER-1]): Regtest `bcrt1...` under `--network signet` MUST fail pre-burn!
    let cross_rec = run(
        &home,
        &[
            "spend-btc".into(),
            "--seed-hex".into(),
            seed_signet.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-hex".into(),
            funding_raw.clone(),
            "--recipient".into(),
            REGTEST_P2WPKH.into(),
            "--recipient-sats".into(),
            "30000".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(&cross_rec, "network mismatch");

    // Off-mainnet sub-dust (< 294 sats for P2WPKH) and Exodus MUST also fail pre-burn!
    let sub_dust = run(
        &home,
        &[
            "spend-btc".into(),
            "--seed-hex".into(),
            seed_signet.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-hex".into(),
            funding_raw.clone(),
            "--recipient".into(),
            SIGNET_P2WPKH.into(),
            "--recipient-sats".into(),
            "200".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(&sub_dust, "dust");

    let exodus_signet = run(
        &home,
        &[
            "spend-btc".into(),
            "--seed-hex".into(),
            seed_signet.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-hex".into(),
            funding_raw.clone(),
            "--recipient".into(),
            TESTNET_EXODUS.into(),
            "--recipient-sats".into(),
            "30000".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(&exodus_signet, "Exodus");

    // Lock is still unburned! Now execute a full Signet `spend-btc` to P2TR + P2WPKH change:
    let ok_out = run(
        &home,
        &[
            "spend-btc".into(),
            "--seed-hex".into(),
            seed_signet.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-hex".into(),
            funding_raw.clone(),
            "--recipient".into(),
            SIGNET_P2TR.into(),
            "--recipient-sats".into(),
            "30000".into(),
            "--change".into(),
            SIGNET_P2WPKH.into(),
            "--change-sats".into(),
            "16500".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert!(ok_out.status.success(), "spend-btc failed: {}", stderr(&ok_out));
    let out_json = stdout(&ok_out);
    assert!(out_json.contains("\"spend_mode\": \"btc_only\""), "{out_json}");
    assert!(out_json.contains("\"op_return_outputs\": 0"), "{out_json}");
    assert!(out_json.contains("\"witness_script_len\": 2526"), "{out_json}");
    assert!(out_json.contains("\"witness_script_ops\": 201"), "{out_json}");
    assert!(out_json.contains("\"hit_out_persisted\": true"), "{out_json}");
    assert!(
        out_json.contains("\"prevout_verified_against_raw_tx\": true"),
        "{out_json}"
    );

    // Decode emitted tx_hex and verify wire transaction shape.
    let tx_marker = "\"tx_hex\": \"";
    let tx_start = out_json.find(tx_marker).unwrap() + tx_marker.len();
    let tx_end = out_json[tx_start..].find('"').unwrap() + tx_start;
    let tx_bytes = hex::decode(&out_json[tx_start..tx_end]).expect("valid tx_hex");
    let decoded = Transaction::deserialize(&tx_bytes).expect("valid SegWit tx");
    assert_eq!(count_op_return_outputs(&decoded), 0);
    assert_eq!(decoded.inputs.len(), 1);
    assert_eq!(decoded.outputs.len(), 2);
    assert_eq!(decoded.outputs[0].value, 16_500);
    assert_eq!(decoded.outputs[1].value, 30_000);
    assert_eq!(decoded.inputs[0].witness.len(), 45);
    assert!(decoded.lock_time < 1_796_000_000);
    assert!(hit_path.exists());

    // Second spend attempt on the burned Signet lock MUST be refused.
    let replay = run(
        &home,
        &[
            "spend-btc".into(),
            "--seed-hex".into(),
            seed_signet,
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-hex".into(),
            funding_raw.clone(),
            "--recipient".into(),
            SIGNET_P2WPKH.into(),
            "--recipient-sats".into(),
            "45000".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(&replay, "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn cli_prev_tx_utxo_guard_and_multithread_spend_pre_burn_refusals_and_e2e() {
    use mastercoin_wire::tx::{TxIn, TxOut};

    let home = uniq_home("prevtx-guard");
    let seed_bytes = [0x84u8; 32];
    let seed_hex = hex::encode(&seed_bytes);

    // Derive the exact Signet rehearsal56 lock scriptPubKey and create its single-use registry.
    let keys = SegwitKeyMaterial::from_seed_105(&seed_bytes, Network::Testnet).unwrap();
    let pub_lock = keys.public_lock(ThresholdSchedule::rehearsal_56()).unwrap();

    let lock_out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-hex".into(),
            seed_hex.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert!(lock_out.status.success(), "{}", stderr(&lock_out));

    // Build a realistic SegWit funding transaction where vout=0 is change and vout=1 pays the PQSB lock.
    let funding_tx = Transaction {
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
        outputs: vec![
            TxOut {
                value: 25_000,
                script_pubkey: p2pkh_script_pubkey(&[0x55; 20]),
            },
            TxOut {
                value: 50_000,
                script_pubkey: pub_lock.wrapper.script_pubkey.clone(),
            },
        ],
        lock_time: 0,
    };
    let funding_raw_hex = hex::encode(&funding_tx.serialize());
    let mut funding_txid_le = funding_tx.txid_bytes();
    funding_txid_le.reverse(); // RPC / CLI big-endian display order
    let funding_txid_hex = hex::encode(&funding_txid_le);

    let prev_tx_file = home.join("funding-tx.hex");
    std::fs::write(&prev_tx_file, format!("  {funding_raw_hex}\n")).unwrap();
    let hit_path = home.join("guarded-hit.json");

    let base_args = || -> Vec<String> {
        vec![
            "spend-btc".into(),
            "--seed-hex".into(),
            seed_hex.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid_hex.clone(),
            "--prev-vout".into(),
            "1".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--prev-tx-file".into(),
            prev_tx_file.display().to_string(),
            "--recipient".into(),
            SIGNET_P2TR.into(),
            "--recipient-sats".into(),
            "46000".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--threads".into(),
            "2".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ]
    };

    // (1) Both --prev-tx-hex and --prev-tx-file refused pre-burn.
    let mut a = base_args();
    a.push("--prev-tx-hex".into());
    a.push(funding_raw_hex.clone());
    assert_refused(&run(&home, &a), "pass only one of --prev-tx-hex or --prev-tx-file");

    // (2) Corrupt --prev-tx-hex refused pre-burn.
    let mut a = base_args();
    remove_flag_with_value(&mut a, "--prev-tx-file");
    a.push("--prev-tx-hex".into());
    a.push("deadbeef".into());
    assert_refused(&run(&home, &a), "cannot deserialize funding transaction");

    // (3) RBF / wrong --prev-txid mismatch refused pre-burn.
    let mut a = base_args();
    set_flag(&mut a, "--prev-txid", &"99".repeat(32));
    assert_refused(&run(&home, &a), "txid");

    // (4) Out-of-range --prev-vout refused pre-burn.
    let mut a = base_args();
    set_flag(&mut a, "--prev-vout", "2");
    assert_refused(&run(&home, &a), "has 2 output(s)");

    // (5) Wrong --prev-vout (pointing at vout=0 P2PKH change instead of vout=1 PQSB lock) refused pre-burn.
    let mut a = base_args();
    set_flag(&mut a, "--prev-vout", "0");
    set_flag(&mut a, "--prev-sats", "25000");
    set_flag(&mut a, "--recipient-sats", "21000");
    assert_refused(&run(&home, &a), "scriptPubKey");

    // (6) 1-satoshi --prev-sats typo refused pre-burn!
    let mut a = base_args();
    set_flag(&mut a, "--prev-sats", "50001");
    assert_refused(&run(&home, &a), "50000 sats");

    // (7) --hit-out aliasing --prev-tx-file refused pre-burn.
    let mut a = base_args();
    set_flag(&mut a, "--hit-out", &prev_tx_file.display().to_string());
    assert_refused(&run(&home, &a), "--prev-tx-file");

    // (8) Out-of-bounds --threads refused pre-burn.
    let mut a = base_args();
    set_flag(&mut a, "--threads", "257");
    assert_refused(&run(&home, &a), "--threads must be in 0..=256");

    // (9) spend-class-c also enforces --prev-tx-file pre-burn!
    let class_c_mismatch = run(
        &home,
        &[
            "spend-class-c".into(),
            "--seed-hex".into(),
            seed_hex.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid_hex.clone(),
            "--prev-vout".into(),
            "1".into(),
            "--prev-sats".into(),
            "49999".into(),
            "--prev-tx-file".into(),
            prev_tx_file.display().to_string(),
            "--recipient".into(),
            REGTEST_CHANGE_P2PKH.into(),
            "--recipient-sats".into(),
            "546".into(),
            "--omni-payload-hex".into(),
            "00000000000000020000000005f5e100".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(&class_c_mismatch, "50000 sats");

    // (9b) spend-class-c Phase-2 scriptPubKey binding: pointing at
    // vout 0 (P2PKH change paying someone else, with its correct
    // value so the Phase-1 txid/value check passes) is refused
    // pre-burn because the output does not pay this lock. Deleting
    // the Phase-2 `validate_prevout_against_raw_tx(.., Some(spk))`
    // call in `try_cmd_spend_class_c` lets this spend burn and
    // grind, so this case fails under that mutation.
    let class_c_wrong_script = run(
        &home,
        &[
            "spend-class-c".into(),
            "--seed-hex".into(),
            seed_hex.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid_hex.clone(),
            "--prev-vout".into(),
            "0".into(),
            "--prev-sats".into(),
            "25000".into(),
            "--prev-tx-file".into(),
            prev_tx_file.display().to_string(),
            "--recipient".into(),
            REGTEST_CHANGE_P2PKH.into(),
            "--recipient-sats".into(),
            "546".into(),
            "--omni-payload-hex".into(),
            "00000000000000020000000005f5e100".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(&class_c_wrong_script, "scriptPubKey");

    // (10) Omitting the prev-tx guard entirely is refused pre-burn on
    // the BTC path (mandatory-guard regression).
    let mut a = base_args();
    remove_flag_with_value(&mut a, "--prev-tx-file");
    assert_refused(
        &run(&home, &a),
        "missing required --prev-tx-hex or --prev-tx-file",
    );

    // (11) Same omission on the class-C path is refused pre-burn.
    let class_c_missing = run(
        &home,
        &[
            "spend-class-c".into(),
            "--seed-hex".into(),
            seed_hex.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
            "--prev-txid".into(),
            funding_txid_hex.clone(),
            "--prev-vout".into(),
            "1".into(),
            "--prev-sats".into(),
            "50000".into(),
            "--recipient".into(),
            REGTEST_CHANGE_P2PKH.into(),
            "--recipient-sats".into(),
            "546".into(),
            "--omni-payload-hex".into(),
            "00000000000000020000000005f5e100".into(),
            "--mtp".into(),
            "1796000000".into(),
            "--max-trials".into(),
            "100000".into(),
            "--hit-out".into(),
            hit_path.display().to_string(),
        ],
    );
    assert_refused(
        &class_c_missing,
        "missing required --prev-tx-hex or --prev-tx-file",
    );

    // Lock is STILL unburned after all pre-burn refusals! Now run the valid multi-thread spend:
    let ok_out = run(&home, &base_args());
    assert!(
        ok_out.status.success(),
        "valid guarded spend-btc failed: {}",
        stderr(&ok_out)
    );
    let out_json = stdout(&ok_out);
    assert!(
        out_json.contains("\"prevout_verified_against_raw_tx\": true"),
        "{out_json}"
    );
    assert!(out_json.contains("\"threads\": 2"), "{out_json}");
    assert!(out_json.contains("\"hit_out_persisted\": true"), "{out_json}");
    assert!(hit_path.exists());

    // Ensure atomic --hit-out left zero .tmp files behind.
    let leftovers: Vec<_> = std::fs::read_dir(&home)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");

    // Verify spent outpoint in emitted transaction matches (funding_tx.txid_bytes(), 1).
    let tx_marker = "\"tx_hex\": \"";
    let tx_start = out_json.find(tx_marker).unwrap() + tx_marker.len();
    let tx_end = out_json[tx_start..].find('"').unwrap() + tx_start;
    let decoded =
        Transaction::deserialize(&hex::decode(&out_json[tx_start..tx_end]).unwrap()).unwrap();
    assert_eq!(decoded.inputs[0].previous_output.txid, funding_tx.txid_bytes());
    assert_eq!(decoded.inputs[0].previous_output.vout, 1);
    assert_eq!(decoded.inputs[0].witness.len(), 45);

    // Subsequent replay MUST fail as already used or burned.
    assert_refused(&run(&home, &base_args()), "already used or burned");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn cli_missing_prev_tx_refused_before_burn_then_valid_class_c_and_mainnet_spends() {
    // (b) Class-C: omission refused, lock unburned, valid class-C
    // spend with the prev-tx afterwards succeeds. Reverting the
    // mandatory requirement makes the omission reach the burn/grind
    // and this test fail.
    let home = uniq_home("missing-prevtx-class-c");
    let seed_bytes = [0x85u8; 32];
    let seed_hex = hex::encode(&seed_bytes);
    let lock_out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-hex".into(),
            seed_hex.clone(),
            "--network".into(),
            "signet".into(),
            "--profile".into(),
            "rehearsal56".into(),
        ],
    );
    assert!(lock_out.status.success(), "{}", stderr(&lock_out));
    let (funding_txid, funding_raw) = funding_tx_hex(
        &seed_bytes,
        Network::Testnet,
        ThresholdSchedule::rehearsal_56(),
        50_000,
    );
    let hit_path = home.join("class-c-hit.json");
    let class_c_args = |with_prev_tx: bool| -> Vec<String> {
        let mut v = vec![
            "spend-class-c".to_string(),
            "--seed-hex".to_string(),
            seed_hex.clone(),
            "--network".to_string(),
            "signet".to_string(),
            "--profile".to_string(),
            "rehearsal56".to_string(),
            "--prev-txid".to_string(),
            funding_txid.clone(),
            "--prev-vout".to_string(),
            "0".to_string(),
            "--prev-sats".to_string(),
            "50000".to_string(),
        ];
        if with_prev_tx {
            v.push("--prev-tx-hex".to_string());
            v.push(funding_raw.clone());
        }
        v.extend([
            "--recipient".to_string(),
            REGTEST_CHANGE_P2PKH.to_string(),
            "--recipient-sats".to_string(),
            "46000".to_string(),
            "--omni-payload-hex".to_string(),
            "00000000000000020000000005f5e100".to_string(),
            "--mtp".to_string(),
            "1796000000".to_string(),
            "--max-trials".to_string(),
            "100000".to_string(),
            "--hit-out".to_string(),
            hit_path.display().to_string(),
        ]);
        v
    };
    assert_refused(
        &run(&home, &class_c_args(false)),
        "missing required --prev-tx-hex or --prev-tx-file",
    );
    let ok_out = run(&home, &class_c_args(true));
    assert!(
        ok_out.status.success(),
        "valid class-C spend after omission refusal failed: {}",
        stderr(&ok_out)
    );
    let out_json = stdout(&ok_out);
    assert!(
        out_json.contains("\"prevout_verified_against_raw_tx\": true"),
        "{out_json}"
    );
    assert_refused(&run(&home, &class_c_args(true)), "already used or burned");
    let _ = std::fs::remove_dir_all(&home);

    // (c) Mainnet-flagged BTC invocation omitting both prev-tx flags
    // is refused before burn; the same invocation with the prev-tx
    // then reaches the grind (burning on --max-trials 0).
    let home = uniq_home("missing-prevtx-mainnet");
    let seed_file = write_seed_file(&home, "86");
    let lock_out = run(
        &home,
        &[
            "lock-info".into(),
            "--create-lock-registry".into(),
            "--seed-file".into(),
            seed_file.clone(),
            "--network".into(),
            "mainnet".into(),
            "--profile".into(),
            "bits80".into(),
        ],
    );
    assert!(lock_out.status.success(), "{}", stderr(&lock_out));
    let (funding_txid, funding_raw) = funding_tx_hex(
        &[0x86; 32],
        Network::Mainnet,
        ThresholdSchedule::from_profile(SecurityProfile::Bits80),
        50_000,
    );
    let mainnet_args = |with_prev_tx: bool| -> Vec<String> {
        let mut v = vec![
            "spend-btc".to_string(),
            "--seed-file".to_string(),
            seed_file.clone(),
            "--network".to_string(),
            "mainnet".to_string(),
            "--profile".to_string(),
            "bits80".to_string(),
            "--prev-txid".to_string(),
            funding_txid.clone(),
            "--prev-vout".to_string(),
            "0".to_string(),
            "--prev-sats".to_string(),
            "50000".to_string(),
        ];
        if with_prev_tx {
            v.push("--prev-tx-hex".to_string());
            v.push(funding_raw.clone());
        }
        v.extend([
            "--recipient".to_string(),
            MAINNET_P2WPKH.to_string(),
            "--recipient-sats".to_string(),
            "45000".to_string(),
            "--mtp".to_string(),
            "1796000000".to_string(),
            "--max-trials".to_string(),
            "0".to_string(),
            "--hit-out".to_string(),
            home.join("mainnet-hit.json").display().to_string(),
            "--enable-mainnet".to_string(),
            "--accept-undersized-max-trials".to_string(),
            "--mainnet-confirmation".to_string(),
            MAINNET_CONFIRMATION_PHRASE.to_string(),
        ]);
        v
    };
    assert_refused(
        &run(&home, &mainnet_args(false)),
        "missing required --prev-tx-hex or --prev-tx-file",
    );
    assert_refused(
        &run(&home, &mainnet_args(true)),
        "grind failed (lock remains burned)",
    );
    assert_refused(&run(&home, &mainnet_args(true)), "already used or burned");
    let _ = std::fs::remove_dir_all(&home);
}

