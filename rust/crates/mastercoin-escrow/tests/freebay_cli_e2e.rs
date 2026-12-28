//! End-to-end subprocess CLI integration tests for `mastercoin-freebay`.
//!
//! Exercises:
//! 1. `keygen` + `--wif-file` secret hygiene & redaction
//! 2. `listing-create` (plus ExodusAddress & Mainnet native witness Class C recipient rejections)
//! 3. `dcan-prove` & `dcan-verify` (Bitcoin L1 65-byte `DCAN` provenance + `--for-checkout` gate)
//! 4. Live `mirror-serve` daemon subprocess + `mirror-submit` + zero-search-leakage `search`
//!    (`dcan_verified: true`)
//! 5. `legal-hold-placed` fencing (`dcan-verify --for-checkout true` fail-closed + `search` fence)
//! 6. Higher-epoch `legal-hold-released` unfencing -> `listing-update --state sold-out`
//! 7. RFC 7686 `.onion` fail-closed rejection without `--socks5`

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-freebay")
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("spawn mastercoin-freebay");
    assert!(
        out.status.success(),
        "mastercoin-freebay {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn run_err(args: &[&str]) -> String {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("spawn mastercoin-freebay");
    assert!(
        !out.status.success(),
        "mastercoin-freebay {:?} unexpectedly succeeded:\nstdout: {}",
        args,
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8(out.stderr).expect("utf8 stderr")
}

fn json_str_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing '{key}' in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated '{key}' in {json}"));
    rest[..end].to_string()
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let p = std::env::temp_dir().join(format!("mc_freebay_e2e_{tag}_{}", hex::encode(&rnd)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn freebay_cli_full_dcan_provenance_legal_hold_fence_mirror_and_sold_out_e2e() {
    let dir = TempDir::new("full_lifecycle");
    let feed_file = dir.0.join("mirror_feed.json");

    // 1. Spawn live `mastercoin-freebay mirror-serve` daemon subprocess bound to 127.0.0.1:0
    let mut child = Command::new(bin())
        .args([
            "mirror-serve",
            "--bind",
            "127.0.0.1:0",
            "--feed",
            feed_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mirror-serve");
    let stdout = child.stdout.take().expect("child stdout");
    let _daemon = ChildGuard(child);

    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read mirror-serve ready banner");
    assert!(ready_line.contains("\"ok\":true"), "banner: {ready_line}");
    let mirror_addr = json_str_field(&ready_line, "listening");

    // 2. Keygen for seller and escrow arbiter / title controller
    let seller_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seller_wif = json_str_field(&seller_kg, "wif");
    let seller_p2pkh = json_str_field(&seller_kg, "p2pkh_address");

    let arb_kg = run_ok(&["keygen", "--network", "regtest"]);
    let arb_wif = json_str_field(&arb_kg, "wif");
    let arb_pk = json_str_field(&arb_kg, "pubkey");

    let seller_wif_file = dir.0.join("seller.wif");
    fs::write(&seller_wif_file, format!("{seller_wif}\n")).unwrap();

    // 3. Create signed Buy-It-Now physical-asset listing with optional 2-of-3 arbiter protection
    let listing_file = dir.0.join("listing.json");
    let listing_out = run_ok(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "1972 Precision Oscilloscope Tektronix",
        "--category",
        "electronics",
        "--condition",
        "good",
        "--summary",
        "Calibrated bench oscilloscope with vault serial provenance",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "125000000",
        "--arbiter-pubkey",
        &arb_pk,
        "--timeout-blocks",
        "144",
        "--arbiter-fee-bps",
        "50",
        "--allow-best-offer",
        "true",
        "--rails",
        "omni-l1,escrow-2of3",
        "--created-at",
        "1765000000",
        "--ttl-secs",
        "604800",
        "--out",
        listing_file.to_str().unwrap(),
    ]);
    let listing_id = json_str_field(&listing_out, "listing_id");
    assert_eq!(listing_id.len(), 64);

    // 4. Create & verify Bitcoin L1 `DCAN` genesis `title-minted` provenance proof
    let proof_minted_file = dir.0.join("proof_minted.json");
    let ev_minted = hex::encode(&sha256(b"oscilloscope-calibration-cert-v1"));
    run_ok(&[
        "dcan-prove",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-TEK-1972-404",
        "--event",
        "title-minted",
        "--summary",
        "Serial number & calibration seal anchored to Bitcoin L1 DCAN",
        "--evidence-sha256",
        &ev_minted,
        "--epoch-seq",
        "1",
        "--timestamp",
        "1765000010",
        "--out",
        proof_minted_file.to_str().unwrap(),
    ]);

    let verify_minted = run_ok(&[
        "dcan-verify",
        "--proof-file",
        proof_minted_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    assert!(verify_minted.contains("\"ok\":true"));
    assert!(verify_minted.contains("\"active_legal_hold\":false"));

    // 5. Submit listing + DCAN provenance proof to mirror and run zero-search-leakage `search`
    let sub1 = run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        listing_file.to_str().unwrap(),
    ]);
    assert!(sub1.contains("\"seq\":0"));

    // Duplicate re-submission handled idempotently
    let sub1_dup = run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        listing_file.to_str().unwrap(),
    ]);
    assert!(sub1_dup.contains("\"duplicate\":true"));

    let sub2 = run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        proof_minted_file.to_str().unwrap(),
    ]);
    assert!(sub2.contains("\"seq\":1"));

    let search1 = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "oscilloscope",
        "--timestamp",
        "1765000100",
    ]);
    assert!(search1.contains("\"count\":1"), "got: {search1}");
    assert!(search1.contains("\"dcan_verified\":true"), "got: {search1}");
    assert!(
        search1.contains("\"dcan_event_kind\":\"title_minted\""),
        "got: {search1}"
    );
    assert!(search1.contains(&listing_id), "got: {search1}");

    // 6. Designated arbiter places a `legal-hold-placed` proof (chained onto proof_minted)
    // Negative check first: mismatched `--vault-id` with `--prev-proof-file` MUST fail closed!
    let ev_hold = hex::encode(&sha256(b"dispute-freeze-warrant-01"));
    let mismatch_vault_err = run_err(&[
        "dcan-prove",
        "--wif",
        &arb_wif,
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--prev-proof-file",
        proof_minted_file.to_str().unwrap(),
        "--vault-id",
        "WRONG-VAULT-999",
        "--event",
        "legal-hold-placed",
        "--summary",
        "Mismatched vault ID must fail closed",
        "--evidence-sha256",
        &ev_hold,
        "--epoch-seq",
        "2",
        "--timestamp",
        "1765000200",
    ]);
    assert!(
        mismatch_vault_err.contains("does not match --prev-proof-file asset_vault_id"),
        "got: {mismatch_vault_err}"
    );

    let proof_hold_file = dir.0.join("proof_hold.json");
    run_ok(&[
        "dcan-prove",
        "--wif",
        &arb_wif,
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--prev-proof-file",
        proof_minted_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-TEK-1972-404",
        "--event",
        "legal-hold-placed",
        "--summary",
        "Temporary title dispute freeze placed by designated arbiter",
        "--evidence-sha256",
        &ev_hold,
        "--epoch-seq",
        "2",
        "--timestamp",
        "1765000200",
        "--out",
        proof_hold_file.to_str().unwrap(),
    ]);

    // Cryptographic audit proof verification (`--for-checkout false`) succeeds and reports active_legal_hold: true,
    // while `--for-checkout true` MUST fail closed!
    let verify_hold_audit = run_ok(&[
        "dcan-verify",
        "--proof-file",
        proof_hold_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--for-checkout",
        "false",
    ]);
    assert!(verify_hold_audit.contains("\"active_legal_hold\":true"));

    let hold_checkout_err = run_err(&[
        "dcan-verify",
        "--proof-file",
        proof_hold_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    assert!(
        hold_checkout_err.contains("checkout blocked"),
        "got: {hold_checkout_err}"
    );

    // Submit legal-hold-placed to mirror -> `search` hides/fences the held listing!
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        proof_hold_file.to_str().unwrap(),
    ]);
    let search_held = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "oscilloscope",
        "--timestamp",
        "1765000250",
    ]);
    assert!(search_held.contains("\"count\":0"), "got: {search_held}");
    assert!(
        search_held.contains("\"legal_holds_fenced\":1"),
        "got: {search_held}"
    );

    // 6b. Adversarial: disputed seller attempts BOTH `legal-hold-released` AND non-hold `service-record`
    // at `epoch_seq = u64::MAX` -> MUST NOT unfence arbiter's hold OR block arbiter's epoch-3 release!
    let seller_forged_rel_file = dir.0.join("seller_forged_release.json");
    let ev_forged_rel = hex::encode(&sha256(b"seller-self-unfence-attempt"));
    run_ok(&[
        "dcan-prove",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-TEK-1972-404",
        "--event",
        "legal-hold-released",
        "--summary",
        "Disputed seller attempting to lift arbiter hold at u64::MAX",
        "--evidence-sha256",
        &ev_forged_rel,
        "--epoch-seq",
        "18446744073709551615",
        "--timestamp",
        "1765000260",
        "--out",
        seller_forged_rel_file.to_str().unwrap(),
    ]);
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        seller_forged_rel_file.to_str().unwrap(),
    ]);

    let seller_srv_file = dir.0.join("seller_service_record.json");
    let ev_srv = hex::encode(&sha256(b"seller-service-note"));
    run_ok(&[
        "dcan-prove",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-TEK-1972-404",
        "--event",
        "service-record",
        "--summary",
        "Calibration check appended while hold active",
        "--evidence-sha256",
        &ev_srv,
        "--epoch-seq",
        "18446744073709551615",
        "--timestamp",
        "1765000270",
        "--out",
        seller_srv_file.to_str().unwrap(),
    ]);
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        seller_srv_file.to_str().unwrap(),
    ]);

    let search_still_held = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "oscilloscope",
        "--timestamp",
        "1765000280",
    ]);
    assert!(
        search_still_held.contains("\"count\":0"),
        "seller MUST NOT unfence arbiter hold: {search_still_held}"
    );
    assert!(
        search_still_held.contains("\"legal_holds_fenced\":1"),
        "arbiter hold MUST remain sticky: {search_still_held}"
    );

    // 7. Arbiter releases legal hold in epoch 3 -> listing reappears, then seller marks `sold-out`!
    let proof_rel_file = dir.0.join("proof_released.json");
    let ev_rel = hex::encode(&sha256(b"dispute-clearance-02"));
    run_ok(&[
        "dcan-prove",
        "--wif",
        &arb_wif,
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-TEK-1972-404",
        "--event",
        "legal-hold-released",
        "--summary",
        "Dispute resolved; legal hold released",
        "--evidence-sha256",
        &ev_rel,
        "--epoch-seq",
        "3",
        "--timestamp",
        "1765000300",
        "--out",
        proof_rel_file.to_str().unwrap(),
    ]);
    run_ok(&[
        "dcan-verify",
        "--proof-file",
        proof_rel_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        proof_rel_file.to_str().unwrap(),
    ]);

    let search_released = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "oscilloscope",
        "--timestamp",
        "1765000350",
    ]);
    assert!(
        search_released.contains("\"count\":1"),
        "got: {search_released}"
    );
    assert!(
        search_released.contains("\"dcan_event_kind\":\"legal_hold_released\""),
        "got: {search_released}"
    );

    // Submit `listing-update --state sold-out` -> listing disappears from active search
    let upd_file = dir.0.join("sold_out.json");
    let settle_txid = "aa".repeat(32);
    run_ok(&[
        "listing-update",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-id",
        &listing_id,
        "--seq",
        "1",
        "--state",
        "sold-out",
        "--txid",
        &settle_txid,
        "--timestamp",
        "1765000400",
        "--out",
        upd_file.to_str().unwrap(),
    ]);
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        upd_file.to_str().unwrap(),
    ]);

    let search_sold = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "oscilloscope",
        "--timestamp",
        "1765000450",
    ]);
    assert!(search_sold.contains("\"count\":0"), "got: {search_sold}");
}

#[test]
fn freebay_cli_adversarial_class_c_exodus_mainnet_witness_onion_and_flag_guards() {
    let dir = TempDir::new("negatives");

    let main_kg = run_ok(&["keygen", "--network", "mainnet"]);
    let main_wif = json_str_field(&main_kg, "wif");
    let main_pk_hex = json_str_field(&main_kg, "pubkey");
    let mut main_pk = [0u8; 33];
    main_pk.copy_from_slice(&hex::decode(&main_pk_hex).unwrap());
    let main_bech32 = Address::p2wpkh_from_pubkey(&main_pk, Network::Mainnet).encode();

    // 1. Mainnet ExodusAddress rejected (Class C misrouting guard)
    let exodus_err = run_err(&[
        "listing-create",
        "--wif",
        &main_wif,
        "--network",
        "mainnet",
        "--receive-address",
        "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "--title",
        "Bad Exodus Listing",
        "--category",
        "other",
        "--condition",
        "new",
        "--summary",
        "Must fail closed",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "1000",
    ]);
    assert!(exodus_err.contains("ExodusAddress"), "got: {exodus_err}");

    // 2. Mainnet native SegWit (`bc1q...`) Class C recipient rejected
    let segwit_err = run_err(&[
        "listing-create",
        "--wif",
        &main_wif,
        "--network",
        "mainnet",
        "--receive-address",
        &main_bech32,
        "--title",
        "Bad Mainnet Witness Listing",
        "--category",
        "other",
        "--condition",
        "new",
        "--summary",
        "Must fail closed",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "1000",
    ]);
    assert!(segwit_err.contains("SegWit"), "got: {segwit_err}");

    // 3. Invalid WIF error redacts secret input
    let bad_secret = "SUPER_SECRET_NOT_A_WIF_999";
    let wif_err = run_err(&[
        "listing-update",
        "--wif",
        bad_secret,
        "--listing-id",
        &"11".repeat(32),
        "--seq",
        "1",
        "--state",
        "delisted",
    ]);
    assert!(!wif_err.contains(bad_secret), "WIF error leaked secret: {wif_err}");

    // 4. RFC 7686 `.onion` fail-closed without `--socks5`
    let onion_err = run_err(&[
        "search",
        "--mirror",
        "freebaynode77777777777777777777777777777777777777777777.onion:80",
    ]);
    assert!(onion_err.contains("RFC 7686"), "got: {onion_err}");

    // 5. Duplicate & unknown CLI flags rejected
    let dup_err = run_err(&["keygen", "--network", "regtest", "--network", "testnet"]);
    assert!(dup_err.contains("duplicate option"), "got: {dup_err}");

    let _ = dir.0.as_path();
}
