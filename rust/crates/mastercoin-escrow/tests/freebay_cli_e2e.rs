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

#[test]
fn freebay_cli_property_vault_binding_mirror_search_and_adversarial_e2e() {
    use mastercoin_escrow::{
        FreebayDcanProvenanceLog, FreebayFeedArtifact, FreebayProvenanceEventKind,
        FREEBAY_DCAN_PROFILE, RECORD_CONTRACT_DCAN_PROFILE,
    };
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::ductor_anchor::{
        ductor_profile_digest, DuctorL1Anchor, DUCTOR_BATCH_PROFILE_V1,
    };

    let dir = TempDir::new("property_vault");
    let feed_file = dir.0.join("pv_mirror_feed.json");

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
    let mirror_addr = json_str_field(&ready_line, "listening");

    let seller_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seller_wif = json_str_field(&seller_kg, "wif");
    let seller_p2pkh = json_str_field(&seller_kg, "p2pkh_address");
    let seller_sk = SecretKey::from_wif(&seller_wif).unwrap();

    let arb_kg = run_ok(&["keygen", "--network", "regtest"]);
    let arb_wif = json_str_field(&arb_kg, "wif");
    let arb_pk = json_str_field(&arb_kg, "pubkey");

    let seller_wif_file = dir.0.join("seller.wif");
    fs::write(&seller_wif_file, format!("{seller_wif}\n")).unwrap();

    let anchor_e1 = DuctorL1Anchor {
        epoch_seq: 1,
        entry_count: 3,
        merkle_root: sha256(b"record-contract-porsche-911-title-root"),
        profile_digest: ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE),
    };
    let anchor_e1_hex = hex::encode(&anchor_e1.encode().unwrap());
    let l1_txid_hex = "7c".repeat(32);

    // 1. CLI flag validation negatives: unpaired flags, bad DCAN magic, wrong profile, zero txid
    let unpaired_err = run_err(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Unpaired Vault Flag",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "Missing --dcan-anchor must fail",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "500000000",
        "--vault-id",
        "VAULT-ONLY-1",
    ]);
    assert!(
        unpaired_err.contains("must both be provided together"),
        "got: {unpaired_err}"
    );

    let txid_only_err = run_err(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Txid Without Vault",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "--dcan-txid alone must fail",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "500000000",
        "--dcan-txid",
        &l1_txid_hex,
    ]);
    assert!(
        txid_only_err.contains("requires --vault-id and --dcan-anchor"),
        "got: {txid_only_err}"
    );

    let mut bad_magic_raw = anchor_e1.encode().unwrap();
    bad_magic_raw[0] = b'Z';
    let bad_magic_err = run_err(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Bad DCAN Magic",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "Bad magic must fail",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "500000000",
        "--vault-id",
        "VAULT-BAD-MAGIC",
        "--dcan-anchor",
        &hex::encode(&bad_magic_raw),
    ]);
    assert!(bad_magic_err.contains("DCAN magic"), "got: {bad_magic_err}");

    let wrong_prof_anchor = DuctorL1Anchor {
        epoch_seq: 1,
        entry_count: 1,
        merkle_root: sha256(b"wrong-profile"),
        profile_digest: ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1),
    };
    let wrong_prof_err = run_err(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Wrong Profile Digest",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "Wrong profile must fail",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "500000000",
        "--vault-id",
        "VAULT-WRONG-PROF",
        "--dcan-anchor",
        &hex::encode(&wrong_prof_anchor.encode().unwrap()),
    ]);
    assert!(
        wrong_prof_err.contains("profile_digest"),
        "got: {wrong_prof_err}"
    );

    let zero_txid_err = run_err(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Zero L1 Anchor Txid",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "Zero txid must fail",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "500000000",
        "--vault-id",
        "VAULT-ZERO-TXID",
        "--dcan-anchor",
        &anchor_e1_hex,
        "--dcan-txid",
        &"00".repeat(32),
    ]);
    assert!(
        zero_txid_err.contains("l1_anchor_txid"),
        "got: {zero_txid_err}"
    );

    // 2. Happy path: create PropertyVault-bound listing (`65`-byte DCAN anchor + `l1_anchor_txid`),
    //    submit to mirror, verify `search` reports `has_property_vault: true` & `asset_vault_id`!
    let pv_listing_file = dir.0.join("pv_listing.json");
    let pv_listing_json = run_ok(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "1973 Classic Air-Cooled Chassis Deed",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "Vaulted physical vehicle title anchored via 65-byte L1 DCAN",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "950000000",
        "--arbiter-pubkey",
        &arb_pk,
        "--timeout-blocks",
        "144",
        "--arbiter-fee-bps",
        "50",
        "--vault-id",
        "VAULT-CHASSIS-1973-911",
        "--dcan-anchor",
        &anchor_e1_hex,
        "--dcan-txid",
        &l1_txid_hex,
        "--created-at",
        "1766000000",
        "--ttl-secs",
        "604800",
        "--out",
        pv_listing_file.to_str().unwrap(),
    ]);
    assert!(pv_listing_json.contains("\"asset_vault_id\":\"VAULT-CHASSIS-1973-911\""));
    assert!(pv_listing_json.contains(&format!("\"dcan_anchor_hex\":\"{anchor_e1_hex}\"")));
    assert!(pv_listing_json.contains(&format!("\"l1_anchor_txid\":\"{l1_txid_hex}\"")));

    // Tampering `asset_vault_id` in the signed listing JSON MUST invalidate the seller signature!
    let tampered_listing_file = dir.0.join("tampered_pv_listing.json");
    fs::write(
        &tampered_listing_file,
        pv_listing_json.replace("VAULT-CHASSIS-1973-911", "VAULT-CHASSIS-FORGED-999"),
    )
    .unwrap();
    let tampered_sub_err = run_err(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        tampered_listing_file.to_str().unwrap(),
    ]);
    assert!(
        tampered_sub_err.contains("signature"),
        "got: {tampered_sub_err}"
    );

    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        pv_listing_file.to_str().unwrap(),
    ]);

    let search_pv = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "chassis",
        "--timestamp",
        "1766000050",
    ]);
    assert!(search_pv.contains("\"count\":1"), "got: {search_pv}");
    assert!(
        search_pv.contains("\"has_property_vault\":true"),
        "got: {search_pv}"
    );
    assert!(
        search_pv.contains("\"asset_vault_id\":\"VAULT-CHASSIS-1973-911\""),
        "got: {search_pv}"
    );

    // 3. Adversarial cross-binding on `dcan-prove` & `dcan-verify`:
    //    - Seller attaching mismatched `--vault-id` rejected;
    //    - Seller equivocating at pinned `--epoch-seq 1` rejected;
    //    - Seller advancing to `--epoch-seq 2` with matching `--vault-id` succeeds!
    let ev_hash = hex::encode(&sha256(b"chassis-inspection-v2"));
    let wrong_vid_err = run_err(&[
        "dcan-prove",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-file",
        pv_listing_file.to_str().unwrap(),
        "--vault-id",
        "BAIT-SWITCH-VAULT-000",
        "--event",
        "inspection-passed",
        "--summary",
        "Vault-swap attempt",
        "--evidence-sha256",
        &ev_hash,
        "--epoch-seq",
        "2",
        "--timestamp",
        "1766000060",
    ]);
    assert!(
        wrong_vid_err.contains("asset_vault_id"),
        "got: {wrong_vid_err}"
    );

    let equiv_ep1_err = run_err(&[
        "dcan-prove",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-file",
        pv_listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-CHASSIS-1973-911",
        "--event",
        "inspection-passed",
        "--summary",
        "Equivocating merkle_root at pinned epoch 1",
        "--evidence-sha256",
        &ev_hash,
        "--epoch-seq",
        "1",
        "--timestamp",
        "1766000060",
    ]);
    assert!(
        equiv_ep1_err.contains("equivocates"),
        "got: {equiv_ep1_err}"
    );

    // Also craft a valid standalone proof file with mismatched vault ID and verify `dcan-verify --listing-file` rejects it!
    let parsed_pv_listing = match FreebayFeedArtifact::from_verified_json(pv_listing_json.trim())
        .expect("parse pv_listing")
    {
        FreebayFeedArtifact::Listing(l) => l,
        _ => panic!("expected listing"),
    };
    let mut standalone_wrong_log = FreebayDcanProvenanceLog::new();
    standalone_wrong_log
        .append_signed_claim(
            &seller_sk,
            "STANDALONE-WRONG-VAULT".to_string(),
            parsed_pv_listing.listing_id,
            parsed_pv_listing.seller_pubkey,
            FreebayProvenanceEventKind::TitleMinted,
            "Standalone wrong-vault proof".to_string(),
            sha256(b"wrong-v"),
            false,
            1_766_000_065,
        )
        .unwrap();
    let standalone_wrong_file = dir.0.join("standalone_wrong_vault_proof.json");
    fs::write(
        &standalone_wrong_file,
        FreebayFeedArtifact::DcanProvenance(standalone_wrong_log.export_proof(2, 0).unwrap())
            .to_json(),
    )
    .unwrap();
    let verify_wrong_err = run_err(&[
        "dcan-verify",
        "--proof-file",
        standalone_wrong_file.to_str().unwrap(),
        "--listing-file",
        pv_listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    assert!(
        verify_wrong_err.contains("asset_vault_id"),
        "got: {verify_wrong_err}"
    );

    // Valid epoch-2 seller proof verifies cleanly for checkout
    let valid_e2_proof_file = dir.0.join("valid_e2_proof.json");
    run_ok(&[
        "dcan-prove",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--listing-file",
        pv_listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-CHASSIS-1973-911",
        "--event",
        "inspection-passed",
        "--summary",
        "Compression & chassis number inspection passed",
        "--evidence-sha256",
        &ev_hash,
        "--epoch-seq",
        "2",
        "--timestamp",
        "1766000070",
        "--out",
        valid_e2_proof_file.to_str().unwrap(),
    ]);
    let verify_e2 = run_ok(&[
        "dcan-verify",
        "--proof-file",
        valid_e2_proof_file.to_str().unwrap(),
        "--listing-file",
        pv_listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    assert!(verify_e2.contains("\"ok\":true"), "got: {verify_e2}");

    // 4. Adversarial immunity attempt: seller pins `epoch_seq = u64::MAX` inside `listing.property_vault`,
    //    yet designated authority STILL places `LegalHoldPlaced` at `epoch_seq = 1` and fences the listing!
    let max_epoch_anchor = DuctorL1Anchor {
        epoch_seq: u64::MAX,
        entry_count: 1,
        merkle_root: sha256(b"seller-max-epoch-pin"),
        profile_digest: ductor_profile_digest(FREEBAY_DCAN_PROFILE),
    };
    let max_ep_listing_file = dir.0.join("max_ep_listing.json");
    run_ok(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Max-Epoch Pin Industrial Turbine",
        "--category",
        "electronics",
        "--condition",
        "good",
        "--summary",
        "Seller pinned u64::MAX hoping for hold immunity",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "800000000",
        "--arbiter-pubkey",
        &arb_pk,
        "--timeout-blocks",
        "144",
        "--arbiter-fee-bps",
        "50",
        "--vault-id",
        "VAULT-TURBINE-MAX-EP",
        "--dcan-anchor",
        &hex::encode(&max_epoch_anchor.encode().unwrap()),
        "--created-at",
        "1766000100",
        "--ttl-secs",
        "604800",
        "--out",
        max_ep_listing_file.to_str().unwrap(),
    ]);
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        max_ep_listing_file.to_str().unwrap(),
    ]);

    let arb_hold_e1_file = dir.0.join("arb_hold_e1.json");
    let ev_hold = hex::encode(&sha256(b"authority-freeze-at-epoch-1"));
    run_ok(&[
        "dcan-prove",
        "--wif",
        &arb_wif,
        "--listing-file",
        max_ep_listing_file.to_str().unwrap(),
        "--vault-id",
        "VAULT-TURBINE-MAX-EP",
        "--event",
        "legal-hold-placed",
        "--summary",
        "Authority freeze at epoch 1 overrides seller u64::MAX PropertyVault pin",
        "--evidence-sha256",
        &ev_hold,
        "--epoch-seq",
        "1",
        "--timestamp",
        "1766000120",
        "--out",
        arb_hold_e1_file.to_str().unwrap(),
    ]);

    let checkout_blocked = run_err(&[
        "dcan-verify",
        "--proof-file",
        arb_hold_e1_file.to_str().unwrap(),
        "--listing-file",
        max_ep_listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    assert!(
        checkout_blocked.contains("checkout blocked"),
        "got: {checkout_blocked}"
    );

    run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        arb_hold_e1_file.to_str().unwrap(),
    ]);

    let search_turbine = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "turbine",
        "--timestamp",
        "1766000150",
    ]);
    assert!(
        search_turbine.contains("\"count\":0"),
        "got: {search_turbine}"
    );
    assert!(
        search_turbine.contains("\"legal_holds_fenced\":1"),
        "got: {search_turbine}"
    );
}

#[test]
fn freebay_cli_stranger_signed_legal_hold_released_mismatched_vault_checkout_rejected() {
    use mastercoin_escrow::FREEBAY_DCAN_PROFILE;
    use mastercoin_wire::ductor_anchor::{ductor_profile_digest, DuctorL1Anchor};

    let dir = TempDir::new("stranger_release");

    let seller_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seller_wif = json_str_field(&seller_kg, "wif");
    let seller_p2pkh = json_str_field(&seller_kg, "p2pkh_address");
    let arb_kg = run_ok(&["keygen", "--network", "regtest"]);
    let arb_wif = json_str_field(&arb_kg, "wif");
    let arb_pk = json_str_field(&arb_kg, "pubkey");
    let stranger_kg = run_ok(&["keygen", "--network", "regtest"]);
    let stranger_wif = json_str_field(&stranger_kg, "wif");

    let seller_wif_file = dir.0.join("seller.wif");
    fs::write(&seller_wif_file, format!("{seller_wif}\n")).unwrap();

    let anchor = DuctorL1Anchor {
        epoch_seq: 1,
        entry_count: 1,
        merkle_root: sha256(b"stranger-release-vault-real-1"),
        profile_digest: ductor_profile_digest(FREEBAY_DCAN_PROFILE),
    };
    let anchor_hex = hex::encode(&anchor.encode().unwrap());

    // Seller listing bound to VAULT-REAL-1, with an advertised arbiter.
    let listing_file = dir.0.join("listing.json");
    run_ok(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--title",
        "Stranger Release Attack Target",
        "--category",
        "collectibles",
        "--condition",
        "good",
        "--summary",
        "Listing bound to VAULT-REAL-1 for stranger release attack",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "500000000",
        "--arbiter-pubkey",
        &arb_pk,
        "--timeout-blocks",
        "144",
        "--arbiter-fee-bps",
        "50",
        "--vault-id",
        "VAULT-REAL-1",
        "--dcan-anchor",
        &anchor_hex,
        "--created-at",
        "1767000000",
        "--ttl-secs",
        "604800",
        "--out",
        listing_file.to_str().unwrap(),
    ]);

    // Attack: fresh stranger key signs legal-hold-released for COURT-WARRANT-77.
    // dcan-prove succeeds because authority holds are exempt from the seller
    // vault-ID binding; this is exactly the packet the old checkout accepted.
    let stranger_proof_file = dir.0.join("stranger_release.json");
    let ev = hex::encode(&sha256(b"stranger-court-warrant-77"));
    run_ok(&[
        "dcan-prove",
        "--wif",
        &stranger_wif,
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--vault-id",
        "COURT-WARRANT-77",
        "--event",
        "legal-hold-released",
        "--summary",
        "Stranger-signed legal hold release",
        "--evidence-sha256",
        &ev,
        "--epoch-seq",
        "1",
        "--timestamp",
        "1767000010",
        "--out",
        stranger_proof_file.to_str().unwrap(),
    ]);

    // Audit mode still verifies the signature/anchor; checkout must refuse it,
    // both with no --wot-store (fail closed, empty WoT) and with an empty store.
    let audit = run_ok(&[
        "dcan-verify",
        "--proof-file",
        stranger_proof_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--for-checkout",
        "false",
    ]);
    assert!(audit.contains("\"active_legal_hold\":false"), "got: {audit}");

    let wot_path = dir.0.join("wot.json");
    let wot_path_str = wot_path.to_str().unwrap();
    for extra in [Vec::new(), vec!["--wot-store", wot_path_str]] {
        let mut args = vec![
            "dcan-verify",
            "--proof-file",
            stranger_proof_file.to_str().unwrap(),
            "--listing-file",
            listing_file.to_str().unwrap(),
            "--for-checkout",
            "true",
        ];
        args.extend(extra.iter().copied());
        let err = run_err(&args);
        assert!(
            err.contains("not listing seller, advertised arbiter, or WoT-trusted"),
            "stranger legal-hold-released must be refused at checkout, got: {err}"
        );
    }

    // Positive control: the advertised arbiter releasing under the same
    // mismatched warrant vault ID passes checkout without any WoT store.
    let arb_proof_file = dir.0.join("arbiter_release.json");
    run_ok(&[
        "dcan-prove",
        "--wif",
        &arb_wif,
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--vault-id",
        "COURT-WARRANT-77",
        "--event",
        "legal-hold-released",
        "--summary",
        "Advertised arbiter legal hold release",
        "--evidence-sha256",
        &ev,
        "--epoch-seq",
        "1",
        "--timestamp",
        "1767000020",
        "--out",
        arb_proof_file.to_str().unwrap(),
    ]);
    let arb_verify = run_ok(&[
        "dcan-verify",
        "--proof-file",
        arb_proof_file.to_str().unwrap(),
        "--listing-file",
        listing_file.to_str().unwrap(),
        "--for-checkout",
        "true",
    ]);
    assert!(arb_verify.contains("\"ok\":true"), "got: {arb_verify}");
    assert!(
        arb_verify.contains("\"active_legal_hold\":false"),
        "got: {arb_verify}"
    );
}

#[test]
fn freebay_cli_three_axis_privacy_dial_sealed_listing_stealth_relay_and_standing_e2e() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use mastercoin_escrow::reputation::ReceiptOutcome;
    use mastercoin_escrow::wot::{
        AnonymousReview, AttestationKind, BlindReviewToken, BlindedTradeProof, IdentityCard,
        WotAttestation, WotGraph, WotRole,
    };
    use mastercoin_escrow::wot_store::save_wot_graph;
    use mastercoin_escrow::{
        private_receipt_commitment, serialize_selective_receipt_proof_json,
        serialize_trust_manifest_json, sign_and_export_selective_receipt_proof, FreebayFeedArtifact,
        FreebayMirrorClient, JournalPostingInput, OrderedTrustManifest, SettlementJournal,
        SignedWitnessCheckpoint, WitnessKeyGeneration, MSCM1_BUCKET_16K_TOTAL_BYTES, MSCM1_MAGIC,
        MSCM1_VERSION_V1,
    };
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::tx::OutPoint;

    let dir = TempDir::new("privacy_dial");
    let feed_file = dir.0.join("privacy_mirror_feed.json");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Spawn live `mastercoin-freebay mirror-serve` daemon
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
    let mirror_addr = json_str_field(&ready_line, "listening");

    let seller_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seller_wif = json_str_field(&seller_kg, "wif");
    let seller_p2pkh = json_str_field(&seller_kg, "p2pkh_address");
    let seller_sk = SecretKey::from_wif(&seller_wif).unwrap();

    let seed_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seed_sk = SecretKey::from_wif(&json_str_field(&seed_kg, "wif")).unwrap();
    let buyer_kg = run_ok(&["keygen", "--network", "regtest"]);
    let buyer_sk = SecretKey::from_wif(&json_str_field(&buyer_kg, "wif")).unwrap();
    let arb_kg = run_ok(&["keygen", "--network", "regtest"]);
    let arb_sk = SecretKey::from_wif(&json_str_field(&arb_kg, "wif")).unwrap();
    let witness_kg = run_ok(&["keygen", "--network", "regtest"]);
    let witness_sk = SecretKey::from_wif(&json_str_field(&witness_kg, "wif")).unwrap();

    let seller_wif_file = dir.0.join("seller.wif");
    fs::write(&seller_wif_file, format!("{seller_wif}\n")).unwrap();

    let circle_key_hex = "5a".repeat(32);
    let wrong_circle_key_hex = "9b".repeat(32);
    let circle_key_file = dir.0.join("circle.key");
    fs::write(&circle_key_file, format!("{circle_key_hex}\n")).unwrap();

    // Secret circle key redaction on invalid hex
    let bad_ck_secret = "SUPER_SECRET_INVALID_CIRCLE_KEY_777";
    let bad_ck_err = run_err(&[
        "listing-unseal",
        "--sealed-file",
        circle_key_file.to_str().unwrap(),
        "--circle-key",
        bad_ck_secret,
    ]);
    assert!(
        !bad_ck_err.contains(bad_ck_secret),
        "circle-key error leaked secret: {bad_ck_err}"
    );

    // 2. Axis 1: Create `--visibility trusted-circle` listing -> cleartext `mirror-submit` rejected!
    let circle_listing_file = dir.0.join("circle_listing.json");
    let now_s = (now - 5).to_string();
    let eval_now_s = now.to_string();
    run_ok(&[
        "listing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--receive-address",
        &seller_p2pkh,
        "--visibility",
        "trusted-circle",
        "--title",
        "Trusted Circle Cryogenic Amplifier",
        "--category",
        "electronics",
        "--condition",
        "new",
        "--summary",
        "Low-noise amplifier visible only to trusted repeat buyer circle",
        "--asset",
        "MSC",
        "--property-id",
        "1",
        "--price-atomic",
        "320000000",
        "--created-at",
        &now_s,
        "--ttl-secs",
        "86400",
        "--out",
        circle_listing_file.to_str().unwrap(),
    ]);

    let cleartext_leak_err = run_err(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        circle_listing_file.to_str().unwrap(),
    ]);
    assert!(
        cleartext_leak_err.contains("ListingVisibility::Public"),
        "got: {cleartext_leak_err}"
    );

    // Seal in BOTH `4k` and `16k` buckets via `listing-seal`, verify `listing-unseal` with wrong vs right key,
    // tamper MAC/ciphertext negative check, submit to mirror (`POST /freebay/sealed-listing`), and search!
    let sealed_4k_file = dir.0.join("sealed_4k.json");
    let sealed_4k_out = run_ok(&[
        "listing-seal",
        "--listing-file",
        circle_listing_file.to_str().unwrap(),
        "--circle-key-file",
        circle_key_file.to_str().unwrap(),
        "--bucket",
        "4k",
        "--timestamp",
        &eval_now_s,
        "--out",
        sealed_4k_file.to_str().unwrap(),
    ]);
    assert!(!sealed_4k_out.contains("Cryogenic Amplifier"));

    let sealed_16k_file = dir.0.join("sealed_16k.json");
    run_ok(&[
        "listing-seal",
        "--listing-file",
        circle_listing_file.to_str().unwrap(),
        "--circle-key-file",
        circle_key_file.to_str().unwrap(),
        "--bucket",
        "16k",
        "--timestamp",
        &eval_now_s,
        "--out",
        sealed_16k_file.to_str().unwrap(),
    ]);

    // Wrong CircleListingKey -> `matched_circle: false` (Ok(None))
    let unseal_wrong = run_ok(&[
        "listing-unseal",
        "--sealed-file",
        sealed_16k_file.to_str().unwrap(),
        "--circle-key",
        &wrong_circle_key_hex,
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        unseal_wrong.contains("\"matched_circle\":false"),
        "got: {unseal_wrong}"
    );

    // Correct CircleListingKey -> `matched_circle: true` & recovers full signed listing
    let unsealed_out_file = dir.0.join("unsealed_recovered.json");
    let unseal_ok = run_ok(&[
        "listing-unseal",
        "--sealed-file",
        sealed_16k_file.to_str().unwrap(),
        "--circle-key-file",
        circle_key_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
        "--out",
        unsealed_out_file.to_str().unwrap(),
    ]);
    assert!(
        unseal_ok.contains("\"matched_circle\":true"),
        "got: {unseal_ok}"
    );
    assert!(unseal_ok.contains("Trusted Circle Cryogenic Amplifier"));

    // Tampered MAC on `sealed_4k.json` MUST fail closed!
    let orig_mac = json_str_field(&sealed_4k_out, "mac");
    let mut flipped_mac = orig_mac.clone();
    let replacement = if flipped_mac.ends_with('0') { "1" } else { "0" };
    flipped_mac.replace_range(63..64, replacement);
    let tampered_sealed_file = dir.0.join("tampered_sealed.json");
    fs::write(
        &tampered_sealed_file,
        sealed_4k_out.replace(&orig_mac, &flipped_mac),
    )
    .unwrap();
    let tamper_unseal_err = run_err(&[
        "listing-unseal",
        "--sealed-file",
        tampered_sealed_file.to_str().unwrap(),
        "--circle-key-file",
        circle_key_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        tamper_unseal_err.contains("MAC"),
        "got: {tamper_unseal_err}"
    );

    // Submit `sealed_4k.json` AND a 17,552-byte `MSCM1` `StealthCommEnvelope` via `mirror-submit`!
    let sub_sealed = run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        sealed_4k_file.to_str().unwrap(),
    ]);
    assert!(
        sub_sealed.contains("\"artifact_kind\":\"sealed_listing\""),
        "got: {sub_sealed}"
    );

    let mut mscm1_bytes = vec![0x4du8; MSCM1_BUCKET_16K_TOTAL_BYTES];
    mscm1_bytes[0..5].copy_from_slice(MSCM1_MAGIC);
    mscm1_bytes[5] = MSCM1_VERSION_V1;
    mscm1_bytes[6] = 0x03;
    let mscm1_art = FreebayFeedArtifact::StealthCommEnvelope {
        envelope_id_hex: hex::encode(&sha256(&mscm1_bytes)),
        created_at_unix: now - 3,
        expires_at_unix: now + 3_600,
        envelope_bytes: mscm1_bytes,
    };
    let stealth_file = dir.0.join("stealth_16k.json");
    fs::write(&stealth_file, mscm1_art.to_json()).unwrap();
    let sub_stealth = run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        stealth_file.to_str().unwrap(),
    ]);
    assert!(
        sub_stealth.contains("\"artifact_kind\":\"stealth_envelope\""),
        "got: {sub_stealth}"
    );

    // Verify `GET /freebay/feed?cursor=0` directly via client
    let cli = FreebayMirrorClient::new(&mirror_addr, None).unwrap();
    let cursor_page = cli.fetch_feed_cursor(0, 10).unwrap();
    assert_eq!(cursor_page.verified_artifacts.len(), 2);

    // Outsider `search` without `--circle-key` sees `count: 0`, `stealth_envelopes_observed: 1`
    let search_outsider = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--keyword",
        "cryogenic",
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        search_outsider.contains("\"count\":0"),
        "got: {search_outsider}"
    );
    assert!(
        search_outsider.contains("\"stealth_envelopes_observed\":1"),
        "got: {search_outsider}"
    );

    // Circle member `search --circle-key-file` locally unseals and finds the listing (`count: 1`)!
    let search_member = run_ok(&[
        "search",
        "--mirror",
        &mirror_addr,
        "--circle-key-file",
        circle_key_file.to_str().unwrap(),
        "--keyword",
        "cryogenic",
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        search_member.contains("\"count\":1"),
        "got: {search_member}"
    );
    assert!(
        search_member.contains("\"sealed_listings_unsealed\":1"),
        "got: {search_member}"
    );
    assert!(
        search_member.contains("\"visibility\":\"trusted_circle\""),
        "got: {search_member}"
    );

    // 3. Axis 2: `standing-create` & `standing-verify` across all 4 disclosure tiers + adversarial negatives!
    let mut wot = WotGraph::new();
    wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
        .unwrap();
    wot.ingest_attestation(
        WotAttestation::create_signed(
            &seed_sk,
            buyer_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 95 },
            now - 200,
            [0u8; 32],
        )
        .unwrap(),
    )
    .unwrap();
    wot.ingest_attestation(
        WotAttestation::create_signed(
            &seed_sk,
            arb_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 100 },
            now - 200,
            [0u8; 32],
        )
        .unwrap(),
    )
    .unwrap();
    let wot_file = dir.0.join("viewer_wot.json");
    save_wot_graph(&wot_file, &wot).unwrap();

    // Tier 1: `stealth`
    let st_stealth_file = dir.0.join("standing_stealth.json");
    run_ok(&[
        "standing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--tier",
        "stealth",
        "--created-at",
        &now_s,
        "--ttl-secs",
        "86400",
        "--out",
        st_stealth_file.to_str().unwrap(),
    ]);
    let ver_stealth = run_ok(&[
        "standing-verify",
        "--file",
        st_stealth_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        ver_stealth.contains("\"tier\":\"zero_history_stealth\""),
        "got: {ver_stealth}"
    );

    // Tier 2: `blinded-proofs` (+ duplicate stuffing negative!)
    let comm1 = private_receipt_commitment(
        &[0x11; 32],
        1,
        50_000_000,
        ReceiptOutcome::HappyPath,
        &[0x22; 32],
    )
    .unwrap();
    let bp1 = BlindedTradeProof::create_signed(
        &buyer_sk,
        seller_sk.compressed_pubkey(),
        WotRole::Seller,
        comm1,
        2,
        ReceiptOutcome::HappyPath,
        now - 50,
    )
    .unwrap();
    let proofs_ok_file = dir.0.join("proofs_ok.json");
    fs::write(
        &proofs_ok_file,
        format!("{{\"blinded_proofs\":[{}]}}", bp1.to_json()),
    )
    .unwrap();
    let proofs_dup_file = dir.0.join("proofs_dup.json");
    fs::write(
        &proofs_dup_file,
        format!(
            "{{\"blinded_proofs\":[{},{}]}}",
            bp1.to_json(),
            bp1.to_json()
        ),
    )
    .unwrap();

    let dup_bp_err = run_err(&[
        "standing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--tier",
        "blinded-proofs",
        "--min-happy-trades",
        "2",
        "--proofs-file",
        proofs_dup_file.to_str().unwrap(),
        "--created-at",
        &now_s,
    ]);
    assert!(
        dup_bp_err.contains("duplicate BlindedTradeProof"),
        "got: {dup_bp_err}"
    );

    let st_bp_file = dir.0.join("standing_bp.json");
    run_ok(&[
        "standing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--tier",
        "blinded-proofs",
        "--min-happy-trades",
        "1",
        "--proofs-file",
        proofs_ok_file.to_str().unwrap(),
        "--created-at",
        &now_s,
        "--out",
        st_bp_file.to_str().unwrap(),
    ]);
    let ver_bp = run_ok(&[
        "standing-verify",
        "--file",
        st_bp_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        ver_bp.contains("\"wot_reachable_counterparties\":1"),
        "got: {ver_bp}"
    );

    // Tier 3: `reviews-merkle` (+ SingleUseStore `--replay-store` token burn check!)
    let nonce_kg = run_ok(&["keygen", "--network", "regtest"]);
    let nonce_sk = SecretKey::from_wif(&json_str_field(&nonce_kg, "wif")).unwrap();
    let eph_kg = run_ok(&["keygen", "--network", "regtest"]);
    let eph_sk = SecretKey::from_wif(&json_str_field(&eph_kg, "wif")).unwrap();
    let token_id = sha256(b"cli-e2e-review-token-1");
    let alpha = [0x13u8; 32];
    let beta = [0x17u8; 32];
    let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
        &arb_sk.compressed_pubkey(),
        &seller_sk.compressed_pubkey(),
        WotRole::Seller,
        &token_id,
        &eph_sk.compressed_pubkey(),
        &nonce_sk.compressed_pubkey(),
        &alpha,
        &beta,
    )
    .unwrap();
    let blind_s = BlindReviewToken::issue_blind_signature(&arb_sk, nonce_sk, &blinded_c).unwrap();
    let tok = BlindReviewToken::finalize_unblinded(
        arb_sk.compressed_pubkey(),
        seller_sk.compressed_pubkey(),
        WotRole::Seller,
        token_id,
        eph_sk.compressed_pubkey(),
        r_prime,
        &blind_s,
        &alpha,
    )
    .unwrap();
    let review =
        AnonymousReview::create_signed(&eph_sk, tok, 5, sha256(b"5-star-calibration"), now - 40)
            .unwrap();
    let reviews_file = dir.0.join("reviews.json");
    fs::write(
        &reviews_file,
        format!("{{\"blind_reviews\":[{}]}}", review.to_json()),
    )
    .unwrap();

    let mut journal = SettlementJournal::new();
    journal
        .append_posting(JournalPostingInput {
            receipt_id: [0x81; 32],
            funding_outpoint: OutPoint {
                txid: [0x91; 32],
                vout: 0,
            },
            property_id: 1,
            buyer_refund: 0,
            seller_payout: 75_000_000,
            captured_fee: 0,
            memo_hash: sha256(b"cli-merkle-entry"),
        })
        .unwrap();
    let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
        key_id: "cli-witness-1".to_string(),
        generation: 1,
        pubkey: witness_sk.compressed_pubkey(),
    })
    .unwrap();
    let ckpt = SignedWitnessCheckpoint::sign_v1(&journal, 1, now - 30, &witness_sk).unwrap();
    let sel_proof = sign_and_export_selective_receipt_proof(
        &journal,
        &ckpt,
        &manifest,
        [0x81; 32],
        OutPoint {
            txid: [0x91; 32],
            vout: 0,
        },
        1,
        sha256(b"cli-policy"),
        75_000_000,
        0,
        75_000_000,
        0,
        vec![0],
        now - 25,
        &seller_sk,
    )
    .unwrap();
    let merkle_bundle_file = dir.0.join("selective_merkle.json");
    fs::write(
        &merkle_bundle_file,
        format!(
            "{{\"selective_merkle_proofs\":[{}]}}",
            serialize_selective_receipt_proof_json(&sel_proof)
        ),
    )
    .unwrap();
    let pinned_manifest_file = dir.0.join("buyer_pinned_manifest.json");
    fs::write(&pinned_manifest_file, serialize_trust_manifest_json(&manifest)).unwrap();

    let st_curated_file = dir.0.join("standing_curated.json");
    let st_curated_json = run_ok(&[
        "standing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--tier",
        "reviews-merkle",
        "--min-rating",
        "4",
        "--reviews-file",
        reviews_file.to_str().unwrap(),
        "--selective-merkle-file",
        merkle_bundle_file.to_str().unwrap(),
        "--created-at",
        &now_s,
        "--out",
        st_curated_file.to_str().unwrap(),
    ]);
    assert!(
        !st_curated_json.contains("trusted_manifest"),
        "passport JSON MUST NEVER embed a self-supplied trusted_manifest"
    );

    // Omitting `--trust-manifest` when `selective_merkle_proofs` is non-empty MUST fail closed!
    let no_manifest_err = run_err(&[
        "standing-verify",
        "--file",
        st_curated_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        no_manifest_err.contains("OrderedTrustManifest"),
        "got: {no_manifest_err}"
    );

    // Wrong / unpinned buyer manifest MUST fail closed!
    let wrong_witness_kg = run_ok(&["keygen", "--network", "regtest"]);
    let wrong_witness_sk =
        SecretKey::from_wif(&json_str_field(&wrong_witness_kg, "wif")).unwrap();
    let wrong_manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
        key_id: "other-witness".to_string(),
        generation: 1,
        pubkey: wrong_witness_sk.compressed_pubkey(),
    })
    .unwrap();
    let wrong_manifest_file = dir.0.join("wrong_manifest.json");
    fs::write(&wrong_manifest_file, serialize_trust_manifest_json(&wrong_manifest)).unwrap();
    let wrong_manifest_err = run_err(&[
        "standing-verify",
        "--file",
        st_curated_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--trust-manifest",
        wrong_manifest_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        wrong_manifest_err.contains("failed offline verification"),
        "got: {wrong_manifest_err}"
    );

    let replay_wal = dir.0.join("review_replay.wal");
    let ver_curated = run_ok(&[
        "standing-verify",
        "--file",
        st_curated_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--trust-manifest",
        pinned_manifest_file.to_str().unwrap(),
        "--replay-store",
        replay_wal.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        ver_curated.contains("\"selective_merkle_proofs_verified\":1"),
        "got: {ver_curated}"
    );
    // Second verification against the same `--replay-store` WAL MUST reject the replayed `token_id`!
    let replay_err = run_err(&[
        "standing-verify",
        "--file",
        st_curated_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--trust-manifest",
        pinned_manifest_file.to_str().unwrap(),
        "--replay-store",
        replay_wal.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        replay_err.contains("SingleUseStore"),
        "got: {replay_err}"
    );

    // Tier 4: `full-passport` (+ tampered `seller_sig` & revoked seller under `viewer_wot` rejections!)
    let card = IdentityCard::create_signed(
        &seller_sk,
        WotRole::Seller,
        "Zurich Cryogenics Lab".to_string(),
        None,
        None,
        0,
        None,
        now - 100,
    )
    .unwrap();
    let card_file = dir.0.join("seller_card.json");
    fs::write(&card_file, card.to_ingest_json()).unwrap();

    let st_full_file = dir.0.join("standing_full.json");
    let st_full_json = run_ok(&[
        "standing-create",
        "--wif-file",
        seller_wif_file.to_str().unwrap(),
        "--tier",
        "full-passport",
        "--card-file",
        card_file.to_str().unwrap(),
        "--proofs-file",
        proofs_ok_file.to_str().unwrap(),
        "--reviews-file",
        reviews_file.to_str().unwrap(),
        "--created-at",
        &now_s,
        "--out",
        st_full_file.to_str().unwrap(),
    ]);
    let ver_full = run_ok(&[
        "standing-verify",
        "--file",
        st_full_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(
        ver_full.contains("\"tier\":\"full_public_passport\""),
        "got: {ver_full}"
    );

    // Tampered `seller_sig` rejected
    let tampered_full_file = dir.0.join("tampered_standing_full.json");
    fs::write(
        &tampered_full_file,
        st_full_json.replace("Zurich Cryogenics Lab", "Forged Storefront Name"),
    )
    .unwrap();
    let sig_err = run_err(&[
        "standing-verify",
        "--file",
        tampered_full_file.to_str().unwrap(),
        "--timestamp",
        &eval_now_s,
    ]);
    assert!(sig_err.contains("seller_sig"), "got: {sig_err}");

    // Revoke seller in `viewer_wot` -> `standing-verify` fails closed!
    wot.ingest_attestation(
        WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"revoked-seller-e2e"),
            },
            now + 1,
            [0u8; 32],
        )
        .unwrap(),
    )
    .unwrap();
    save_wot_graph(&wot_file, &wot).unwrap();

    let revoked_err = run_err(&[
        "standing-verify",
        "--file",
        st_full_file.to_str().unwrap(),
        "--wot-store",
        wot_file.to_str().unwrap(),
        "--timestamp",
        &(now + 2).to_string(),
    ]);
    assert!(revoked_err.contains("revoked"), "got: {revoked_err}");
}


