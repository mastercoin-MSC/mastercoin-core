//! E2E CLI test for `mastercoin-home-demo`: issue two warranties (one
//! transferable, one not), transfer with the home, void check, export,
//! offline verify, DCAN anchor match, title transfer, and negatives.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-home-demo")
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(bin()).args(args).output().expect("spawn mastercoin-home-demo");
    assert!(
        out.status.success(),
        "mastercoin-home-demo {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn run_err(args: &[&str]) -> String {
    let out = Command::new(bin()).args(args).output().expect("spawn mastercoin-home-demo");
    assert!(
        !out.status.success(),
        "expected failure for {:?}, got success:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
    );
    String::from_utf8(out.stderr).expect("utf8 stderr")
}

#[derive(Clone)]
struct Anch { tx_hex: String, txid: String, payload: String }
fn run_okv(args: Vec<String>) -> String { run_ok(&args.iter().map(|x| x.as_str()).collect::<Vec<_>>()) }
fn run_errv(args: Vec<String>) -> String { run_err(&args.iter().map(|x| x.as_str()).collect::<Vec<_>>()) }
fn anch_args(a: &Anch) -> Vec<String> { vec!["--anchor-tx".into(), a.tx_hex.clone(), "--anchor-txid".into(), a.txid.clone(), "--pinned-head-anchor-txid".into(), a.txid.clone()] }
fn verify_args(att: &str, a: &Anch, warrantor: &str) -> Vec<String> { let mut v = vec!["verify".into(), "--attestation".into(), att.into()]; v.extend(anch_args(a)); v.extend(["--expected-warrantor-pubkeys".into(), warrantor.into()]); v }
fn verify_title_args(att: &str, a: &Anch, authorities: &str) -> Vec<String> { let mut v = vec!["verify-title".into(), "--attestation".into(), att.into()]; v.extend(anch_args(a)); v.extend(["--expected-hold-authorities".into(), authorities.into()]); v }
fn title_transfer_args(vault: &str, key: &str, newc: &str, price: &str, sale: &str, a: &Anch, authorities: &str) -> Vec<String> { let mut v = vec!["title-transfer".into(), "--vault".into(), vault.into(), "--controller-key".into(), key.into(), "--new-controller".into(), newc.into(), "--price".into(), price.into(), "--sale-unix".into(), sale.into()]; v.extend(anch_args(a)); v.extend(["--expected-hold-authorities".into(), authorities.into()]); v }

fn json_str(json: &str, key: &str) -> String {
    let needle = format!("\"{}\":\"", key);
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key '{key}' in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("mastercoin-home-demo-{name}-{}-{ns}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn keygen(dir: &PathBuf, name: &str) -> (String, String) {
    let path = dir.join(name);
    let pubkey = run_ok(&["keygen", "--out", path.to_str().unwrap()]).trim().to_string();
    assert_eq!(pubkey.len(), 66, "keygen must print only the compressed pubkey");
    (path.to_str().unwrap().to_string(), pubkey)
}

struct Fixture {
    dir: PathBuf,
    #[allow(dead_code)]
    passport: String,
    attestation: String,
    attestation_text: String,
    op_return: String,
    payload: String,
    issuer_pk: String,
    anch: Anch,
}

fn build_fixture() -> Fixture {
    let dir = temp_dir("flow");
    let (issuer_key, issuer_pk) = keygen(&dir, "issuer.key");
    let (owner_key, owner_pk) = keygen(&dir, "owner.key");
    let (_owner2_key, owner2_pk) = keygen(&dir, "owner2.key");
    let terms = dir.join("terms.txt");
    fs::write(&terms, b"roof and windows coverage terms v1").unwrap();
    let terms2 = dir.join("terms2.txt");
    fs::write(&terms2, b"labor-only non-transferable terms").unwrap();
    let passport = dir.join("passport.json");
    let passport_s = passport.to_str().unwrap().to_string();
    run_ok(&[
        "passport-create", "--passport", &passport_s,
        "--property-ref", "vault-oak-42", "--owner-pubkey", &owner_pk,
    ]);
    run_ok(&[
        "warranty-issue", "--passport", &passport_s, "--issuer-key", &issuer_key,
        "--warranty-id", "w-windows", "--category", "windows",
        "--start", "1000", "--expires", "9999999999", "--transferable", "true",
        "--terms-file", terms.to_str().unwrap(),
    ]);
    run_ok(&[
        "warranty-issue", "--passport", &passport_s, "--issuer-key", &issuer_key,
        "--warranty-id", "w-labor", "--category", "roof",
        "--start", "1000", "--expires", "9999999999", "--transferable", "false",
        "--terms-file", terms2.to_str().unwrap(),
    ]);
    // claim on the transferable warranty before the sale
    run_ok(&[
        "warranty-claim", "--passport", &passport_s, "--issuer-key", &issuer_key,
        "--warranty-id", "w-windows", "--now", "2000",
    ]);
    run_ok(&[
        "warranty-transfer", "--passport", &passport_s, "--owner-key", &owner_key,
        "--new-owner-pubkey", &owner2_pk, "--sale-unix", "3000",
    ]);
    let att = dir.join("attestation.json");
    run_ok(&["export", "--passport", &passport_s, "--out", att.to_str().unwrap()]);
    let att_text = fs::read_to_string(&att).unwrap();
    let anchor = run_ok(&["anchor-tx", "--passport", &passport_s, "--epoch-seq", "7"]);
    Fixture {
        op_return: json_str(&anchor, "op_return_hex"),
        payload: json_str(&anchor, "dcan_payload_hex"),
        issuer_pk: issuer_pk.clone(),
        anch: Anch { tx_hex: json_str(&anchor, "tx_hex"), txid: json_str(&anchor, "txid"), payload: json_str(&anchor, "dcan_payload_hex") },
        attestation: att.to_str().unwrap().to_string(),
        attestation_text: att_text,
        passport: passport_s,
        dir,
    }
}

#[test]
fn warranty_passport_home_sale_export_verify_and_anchor() {
    let fx = build_fixture();
    // non-transferable warranty is void after the sale; transferable stays active
    assert!(fx.attestation_text.contains("\"warranty_id\":\"w-labor\""), "{}", fx.attestation_text);
    assert!(fx.attestation_text.contains("\"status\":\"void_on_transfer\""), "non-transferable must be void: {}", fx.attestation_text);
    assert!(fx.attestation_text.contains("\"status\":\"active\""), "transferable must stay active: {}", fx.attestation_text);
    assert!(fx.attestation_text.contains("\"claims_fulfilled\":1"), "claim must be recorded: {}", fx.attestation_text);
    // offline verify passes only with actual anchored tx evidence whose
    // txid is pinned independently; bare payload/OP_RETURN fails
    run_okv(verify_args(&fx.attestation, &fx.anch, &fx.issuer_pk));
    run_err(&["verify", "--attestation", &fx.attestation, "--op-return", &fx.op_return, "--expected-warrantor-pubkeys", &fx.issuer_pk]);
    run_err(&["verify", "--attestation", &fx.attestation, "--anchor-payload", &fx.payload, "--expected-warrantor-pubkeys", &fx.issuer_pk]);
    let _ = fs::remove_dir_all(&fx.dir);
}

#[test]
fn verify_rejects_tampered_warranty_and_wrong_issuer() {
    let fx = build_fixture();
    // tampered warranty field (category)
    let tampered = fx.attestation_text.replacen("\"category\":\"windows\"", "\"category\":\"hvac\"", 1);
    assert_ne!(tampered, fx.attestation_text);
    let p1 = fx.dir.join("tampered.json");
    fs::write(&p1, &tampered).unwrap();
    run_errv(verify_args(p1.to_str().unwrap(), &fx.anch, &fx.issuer_pk));
    // issuer signature from another key: issue the same warranty on a second
    // passport with a stranger issuer and graft its signature in
    let dir2 = temp_dir("wrong-issuer");
    let (stranger_key, _spk) = keygen(&dir2, "stranger.key");
    let (_o_key, o_pk) = keygen(&dir2, "owner.key");
    let terms = dir2.join("terms.txt");
    fs::write(&terms, b"roof and windows coverage terms v1").unwrap();
    let pp = dir2.join("passport.json");
    run_ok(&["passport-create", "--passport", pp.to_str().unwrap(), "--property-ref", "vault-oak-42", "--owner-pubkey", &o_pk]);
    run_ok(&[
        "warranty-issue", "--passport", pp.to_str().unwrap(), "--issuer-key", &stranger_key,
        "--warranty-id", "w-windows", "--category", "windows",
        "--start", "1000", "--expires", "9999999999", "--transferable", "true",
        "--terms-file", terms.to_str().unwrap(),
    ]);
    let att2 = dir2.join("att2.json");
    run_ok(&["export", "--passport", pp.to_str().unwrap(), "--out", att2.to_str().unwrap()]);
    let att2_text = fs::read_to_string(&att2).unwrap();
    let foreign_sig = json_str(&att2_text, "issuer_sig");
    let good_sig = json_str(&fx.attestation_text, "issuer_sig");
    let grafted = fx.attestation_text.replacen(&good_sig, &foreign_sig, 1);
    let p2 = fx.dir.join("grafted.json");
    fs::write(&p2, &grafted).unwrap();
    run_errv(verify_args(p2.to_str().unwrap(), &fx.anch, &fx.issuer_pk));
    let _ = fs::remove_dir_all(&fx.dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn verify_rejects_wrong_anchor_root_profile_and_truncated() {
    let fx = build_fixture();
    // forged txid: tx bytes altered so they no longer hash to pinned txid
    let mut forged = fx.anch.clone();
    let last = forged.tx_hex.len() - 2;
    let orig = forged.tx_hex.chars().nth(last).unwrap();
    forged.tx_hex.replace_range(last..last + 1, if orig == '0' { "1" } else { "0" });
    run_errv(verify_args(&fx.attestation, &forged, &fx.issuer_pk));
    // forged OP_RETURN / wrong pinned head: honest tx against a different pin
    let mut wrong_pin = anch_args(&fx.anch);
    wrong_pin[5] = "00".repeat(32);
    let mut args = vec!["verify".to_string(), "--attestation".into(), fx.attestation.clone()];
    args.extend(wrong_pin);
    args.extend(["--expected-warrantor-pubkeys".into(), fx.issuer_pk.clone()]);
    run_errv(args);
    // locally minted payload is never evidence
    run_err(&["verify", "--attestation", &fx.attestation, "--anchor-payload", &fx.payload, "--expected-warrantor-pubkeys", &fx.issuer_pk]);
    // truncated JSON
    let trunc = fx.dir.join("truncated.json");
    fs::write(&trunc, &fx.attestation_text[..fx.attestation_text.len() / 2]).unwrap();
    run_err(&["verify", "--attestation", trunc.to_str().unwrap()]);
    let _ = fs::remove_dir_all(&fx.dir);
}

#[test]
fn transfer_by_non_owner_fails_and_title_hold_blocks_sale() {
    let dir = temp_dir("negatives");
    let (issuer_key, _ipk) = keygen(&dir, "issuer.key");
    let (owner_key, owner_pk) = keygen(&dir, "owner.key");
    let (stranger_key, _spk) = keygen(&dir, "stranger.key");
    let (_o2, owner2_pk) = keygen(&dir, "owner2.key");
    let terms = dir.join("terms.txt");
    fs::write(&terms, b"terms").unwrap();
    let passport = dir.join("passport.json");
    let ps = passport.to_str().unwrap().to_string();
    run_ok(&["passport-create", "--passport", &ps, "--property-ref", "vault-oak-42", "--owner-pubkey", &owner_pk]);
    run_ok(&[
        "warranty-issue", "--passport", &ps, "--issuer-key", &issuer_key,
        "--warranty-id", "w1", "--category", "hvac", "--start", "1000",
        "--expires", "9999999999", "--transferable", "true", "--terms-file", terms.to_str().unwrap(),
    ]);
    // transfer signed by someone who is not the current owner
    run_err(&[
        "warranty-transfer", "--passport", &ps, "--owner-key", &stranger_key,
        "--new-owner-pubkey", &owner2_pk, "--sale-unix", "3000",
    ]);
    // title: transfer works, then a legal hold blocks the next transfer
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let (_third, third_pk) = keygen(&dir, "third.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &buyer_pk]);
    let a0 = title_anchor(&vs);
    run_okv(title_transfer_args(&vs, &seller_key, &buyer_pk, "250000", "4000", &a0, &buyer_pk));
    // title attestation verifies for the new controller
    let title_att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", title_att.to_str().unwrap()]);
    let a1 = title_anchor_prev(&vs, Some(&a0.txid));
    let mut vt = verify_title_args(title_att.to_str().unwrap(), &a1, &buyer_pk);
    vt.extend(["--expected-genesis-pubkey".into(), seller_pk.clone(), "--expected-property-ref".into(), "vault-oak-42".into(), "--anchor-prev-txid".into(), a0.txid.clone()]);
    run_okv(vt);
    let title_text = fs::read_to_string(&title_att).unwrap();
    assert!(title_text.contains("\"transfer_count\":1"), "{title_text}");
    // tampered title controller fails
    let bad_title = dir.join("title-bad.json");
    fs::write(&bad_title, title_text.replacen(&buyer_pk, &third_pk, 1)).unwrap();
    let mut badvt = verify_title_args(bad_title.to_str().unwrap(), &a1, &buyer_pk);
    badvt.extend(["--expected-genesis-pubkey".into(), seller_pk.clone(), "--anchor-prev-txid".into(), a0.txid.clone()]);
    run_errv(badvt);
    // legal hold blocks a further title transfer
    run_ok(&[
        "title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order",
        "--placed-by-key", &buyer_key, "--placed-unix", "5000",
    ]);
    let a2 = title_anchor_prev(&vs, Some(&a1.txid));
    let mut tt = title_transfer_args(&vs, &buyer_key, &third_pk, "260000", "6000", &a2, &buyer_pk);
    tt.extend(["--anchor-prev-txid".into(), a1.txid.clone()]);
    run_errv(tt);
    // key files must never leak secrets onto stdout: keygen printed only a pubkey
    let out = run_ok(&["keygen", "--out", dir.join("extra.key").to_str().unwrap()]);
    assert_eq!(out.trim().len(), 66);
    // keygen must never overwrite an existing key
    run_err(&["keygen", "--out", dir.join("extra.key").to_str().unwrap()]);
    let _ = (issuer_key, owner_key);
    let _ = fs::remove_dir_all(&dir);
}

fn title_anchor_ep(vault: &str, epoch: &str, prev: Option<&str>) -> Anch {
    let mut a = vec!["title-anchor-tx", "--vault", vault, "--epoch-seq", epoch];
    if let Some(p) = prev { a.push("--prev-anchor-txid"); a.push(p); }
    let out = run_ok(&a);
    Anch { tx_hex: json_str(&out, "tx_hex"), txid: json_str(&out, "txid"), payload: json_str(&out, "dcan_payload_hex") }
}
fn chain_hashes_of(vault: &str) -> Vec<String> {
    let text = fs::read_to_string(vault).unwrap();
    let inner = array_inner(&text, "chain_hashes");
    if inner.trim().is_empty() { Vec::new() } else { inner.split(',').map(|x| x.trim().trim_matches('"').to_string()).collect() }
}
fn title_anchor(vault: &str) -> Anch { title_anchor_prev(vault, None) }
fn title_anchor_prev(vault: &str, prev: Option<&str>) -> Anch {
    let mut a = vec!["title-anchor-tx", "--vault", vault, "--epoch-seq", "9"];
    if let Some(p) = prev { a.push("--prev-anchor-txid"); a.push(p); }
    let out = run_ok(&a);
    Anch { tx_hex: json_str(&out, "tx_hex"), txid: json_str(&out, "txid"), payload: json_str(&out, "dcan_payload_hex") }
}
fn warranty_anchor(passport: &str) -> Anch {
    let out = run_ok(&["anchor-tx", "--passport", passport, "--epoch-seq", "7"]);
    Anch { tx_hex: json_str(&out, "tx_hex"), txid: json_str(&out, "txid"), payload: json_str(&out, "dcan_payload_hex") }
}
fn write_tampered(dir: &PathBuf, name: &str, text: String) -> String {
    let p = dir.join(name);
    fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

#[test]
fn verify_rejects_status_claims_and_transfer_history_tampering() {
    let fx = build_fixture();
    let cases: Vec<String> = vec![
        fx.attestation_text.replacen("\"status\":\"void_on_transfer\"", "\"status\":\"active\"", 1),
        fx.attestation_text.replacen("\"status\":\"active\"", "\"status\":\"revoked\"", 1),
        fx.attestation_text.replacen("\"claims_fulfilled\":1", "\"claims_fulfilled\":2", 1),
        fx.attestation_text.replacen("\"sale_unix\":3000", "\"sale_unix\":3001", 1),
        // pasted chain_hashes from another passport would not match recomputed events;
        // flipping one exported chain hash must fail recomputation
        fx.attestation_text.replacen("\"chain_hashes\":[\"", "\"chain_hashes\":[\"0", 1),
    ];
    for (i, tampered) in cases.iter().enumerate() {
        assert_ne!(tampered, &fx.attestation_text, "case {i} must change the attestation");
        let p = write_tampered(&fx.dir, &format!("tamper-{i}.json"), tampered.clone());
        run_errv(verify_args(&p, &fx.anch, &fx.issuer_pk));
    }
    let _ = fs::remove_dir_all(&fx.dir);
}

#[test]
fn verify_rejects_substituted_issuer_key_and_signature() {
    let dir = temp_dir("issuer-sub");
    let (issuer_key, issuer_pk) = keygen(&dir, "issuer.key");
    let (stranger_key, stranger_pk) = keygen(&dir, "stranger.key");
    let (_owner_key, owner_pk) = keygen(&dir, "owner.key");
    let terms = dir.join("terms.txt");
    fs::write(&terms, b"terms v1").unwrap();
    let passport = dir.join("passport.json");
    let ps = passport.to_str().unwrap().to_string();
    run_ok(&["passport-create", "--passport", &ps, "--property-ref", "vault-oak-42", "--owner-pubkey", &owner_pk]);
    run_ok(&["warranty-issue", "--passport", &ps, "--issuer-key", &issuer_key, "--warranty-id", "w1", "--category", "hvac", "--start", "1000", "--expires", "9999999999", "--transferable", "true", "--terms-file", terms.to_str().unwrap()]);
    let att = dir.join("att.json");
    run_ok(&["export", "--passport", &ps, "--out", att.to_str().unwrap()]);
    let text = fs::read_to_string(&att).unwrap();
    let wpayload = warranty_anchor(&ps);
    run_okv(verify_args(att.to_str().unwrap(), &wpayload, &issuer_pk));
    // genesis owner binding: no transfers yet, replacing the owner must fail
    let (_o2, other_pk) = keygen(&dir, "other.key");
    let owner_tampered = text.replacen(&owner_pk, &other_pk, 1);
    assert_ne!(owner_tampered, text);
    run_errv(verify_args(&write_tampered(&dir, "owner.json", owner_tampered), &wpayload, &issuer_pk));
    // substituted issuer key + a signature made by that key over the same payload
    // (obtained by issuing the identical warranty with the stranger key elsewhere)
    let dir2 = temp_dir("issuer-sub2");
    let (_ok2, owner2_pk) = keygen(&dir2, "owner.key");
    let terms2 = dir2.join("terms.txt");
    fs::write(&terms2, b"terms v1").unwrap();
    let pp2 = dir2.join("passport.json");
    run_ok(&["passport-create", "--passport", pp2.to_str().unwrap(), "--property-ref", "vault-oak-42", "--owner-pubkey", &owner2_pk]);
    run_ok(&["warranty-issue", "--passport", pp2.to_str().unwrap(), "--issuer-key", &stranger_key, "--warranty-id", "w1", "--category", "hvac", "--start", "1000", "--expires", "9999999999", "--transferable", "true", "--terms-file", terms2.to_str().unwrap()]);
    let att2 = dir2.join("att2.json");
    run_ok(&["export", "--passport", pp2.to_str().unwrap(), "--out", att2.to_str().unwrap()]);
    let text2 = fs::read_to_string(&att2).unwrap();
    let good_pk = json_str(&text, "issuer_pubkey");
    let good_sig = json_str(&text, "issuer_sig");
    let bad_sig = json_str(&text2, "issuer_sig");
    let substituted = text.replacen(&good_pk, &stranger_pk, 1).replacen(&good_sig, &bad_sig, 1);
    assert_ne!(substituted, text);
    run_errv(verify_args(&write_tampered(&dir, "sub.json", substituted), &wpayload, &issuer_pk));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn verify_rejects_parser_abuse_and_title_chain_tampering() {
    let fx = build_fixture();
    // out-of-range version, string-where-int-expected, duplicate keys
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "v257.json", fx.attestation_text.replacen("\"v\":1", "\"v\":257", 1))]);
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "vstr.json", fx.attestation_text.replacen("\"v\":1", "\"v\":\"1\"", 1))]);
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "dup.json", fx.attestation_text.replacen("{\"v\":1,", "{\"v\":1,\"v\":1,", 1))]);
    // deep nesting must error, not overflow the stack
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "deep.json", "[".repeat(200_000))]);
    // title: genesis, transfer chain and signed holds are all bound
    let dir = temp_dir("title-tamper");
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let (_third, third_pk) = keygen(&dir, "third.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &buyer_pk]);
    let a0 = title_anchor(&vs);
    run_okv(title_transfer_args(&vs, &seller_key, &buyer_pk, "250000", "4000", &a0, &buyer_pk));
    run_ok(&["title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order", "--placed-by-key", &buyer_key, "--placed-unix", "5000"]);
    let title_att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", title_att.to_str().unwrap()]);
    let title_text = fs::read_to_string(&title_att).unwrap();
    let ta = title_anchor(&vs);
    { let mut v = verify_title_args(title_att.to_str().unwrap(), &ta, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_okv(v); }
    assert!(title_text.contains("\"legal_hold\":true"), "{title_text}");
    { let mut v = verify_title_args(&write_tampered(&dir, "t1.json", title_text.replacen(&seller_pk, &third_pk, 1)), &ta, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    { let mut v = verify_title_args(&write_tampered(&dir, "t2.json", title_text.replacen("\"price\":250000", "\"price\":250001", 1)), &ta, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    { let mut v = verify_title_args(&write_tampered(&dir, "t3.json", title_text.replacen("court-order", "court-ord3r", 1)), &ta, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    { let mut v = verify_title_args(&write_tampered(&dir, "t4.json", title_text.replacen("\"transfer_count\":1", "\"transfer_count\":257", 1)), &ta, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    let _ = fs::remove_dir_all(&fx.dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn title_hold_requires_authorized_signer_and_valid_inputs() {
    let dir = temp_dir("hold-auth");
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (authority_key, authority_pk) = keygen(&dir, "authority.key");
    let (stranger_key, _stranger_pk) = keygen(&dir, "stranger.key");
    let (_buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &authority_pk]);
    // old unsigned form must be rejected (unknown option)
    run_err(&["title-hold", "--vault", &vs, "--hold-id", "h0", "--reason", "court-order", "--placed-by", &authority_pk, "--placed-unix", "5000"]);
    // stranger key is not an authorized authority
    run_err(&["title-hold", "--vault", &vs, "--hold-id", "h0", "--reason", "court-order", "--placed-by-key", &stranger_key, "--placed-unix", "5000"]);
    // zero placed_unix and invalid reasons rejected before writing
    run_err(&["title-hold", "--vault", &vs, "--hold-id", "h0", "--reason", "court-order", "--placed-by-key", &authority_key, "--placed-unix", "0"]);
    run_err(&["title-hold", "--vault", &vs, "--hold-id", "h0", "--reason", &"x".repeat(129), "--placed-by-key", &authority_key, "--placed-unix", "5000"]);
    // zero sale_unix rejected before writing
    run_err(&["title-transfer", "--vault", &vs, "--controller-key", &seller_key, "--new-controller", &buyer_pk, "--price", "1", "--sale-unix", "0"]);
    // authorized signer succeeds and blocks transfer
    run_ok(&["title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order", "--placed-by-key", &authority_key, "--placed-unix", "5000"]);
    let ha = title_anchor(&vs);
    run_errv(title_transfer_args(&vs, &seller_key, &buyer_pk, "1", "6000", &ha, &authority_pk));
    // tampering the hold signature in the exported attestation fails
    let title_att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &seller_key, "--out", title_att.to_str().unwrap()]);
    let text = fs::read_to_string(&title_att).unwrap();
    let ha2 = title_anchor(&vs);
    { let mut v = verify_title_args(title_att.to_str().unwrap(), &ha2, &authority_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_okv(v); }
    // flip last hex chars of hold sig: find legal_holds sig field
    let sig = json_str(&text, "sig");
    let flipped = format!("{}0", &sig[..sig.len() - 1]);
    let bad = text.replacen(&sig, &flipped, 1);
    if bad != text {
        { let mut v = verify_title_args(&write_tampered(&dir, "hsig.json", bad), &ha2, &authority_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    }
    // deleting the hold from the attestation must fail (controller sig / chain)
    let deleted = text.replacen("\"legal_hold\":true", "\"legal_hold\":false", 1);
    { let mut v = verify_title_args(&write_tampered(&dir, "del.json", deleted), &ha2, &authority_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_title_requires_pin_and_title_anchor_matches() {
    let dir = temp_dir("title-pin");
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let (_stranger_key, stranger_pk) = keygen(&dir, "stranger.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk]);
    let g0 = title_anchor(&vs);
    run_okv(title_transfer_args(&vs, &seller_key, &buyer_pk, "250000", "4000", &g0, ""));
    let title_att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", title_att.to_str().unwrap()]);
    let att_s = title_att.to_str().unwrap().to_string();
    // unpinned verify-title must fail closed, never print "verified"
    let err = run_err(&["verify-title", "--attestation", &att_s]);
    assert!(err.contains("expected-genesis") || err.contains("anchor") || err.contains("expected-hold-authorities"), "{err}");
    // wrong genesis / wrong property ref fail
    let cur_pin = title_anchor(&vs);
    { let mut v = verify_title_args(&att_s, &cur_pin, ""); v.extend(["--expected-genesis-pubkey".into(), stranger_pk.clone()]); run_errv(v); }
    { let mut v = verify_title_args(&att_s, &cur_pin, ""); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone(), "--expected-property-ref".into(), "other-vault".into()]); run_errv(v); }
    // title anchor tx verifies; locally minted payload alone fails closed
    run_err(&["verify-title", "--attestation", &att_s, "--anchor-payload", &cur_pin.payload, "--expected-hold-authorities", ""]);
    let ok_out = run_okv(verify_title_args(&att_s, &cur_pin, ""));
    assert!(ok_out.contains("\"anchored\":true"), "{ok_out}");
    assert!(ok_out.contains("\"genesis_controller_pubkey\""), "{ok_out}");
    assert!(ok_out.contains("\"transfer_count\":1"), "{ok_out}");
    // forged txid fails
    let mut forged = cur_pin.clone(); let n = forged.tx_hex.len()-2; let c = forged.tx_hex.chars().nth(n).unwrap(); forged.tx_hex.replace_range(n..n+1, if c=='0' {"1"} else {"0"});
    run_errv(verify_title_args(&att_s, &forged, ""));
    // title-transfer with a mismatched anchor is refused; with matching anchor succeeds
    let (_third_key, third_pk) = keygen(&dir, "third.key");
    run_errv(title_transfer_args(&vs, &buyer_key, &third_pk, "1", "5000", &forged, ""));
    run_okv(title_transfer_args(&vs, &buyer_key, &third_pk, "1", "5000", &cur_pin, ""));
    // fake vault with same id but different genesis cannot pass pinned verify
    let dir2 = temp_dir("title-fake");
    let (fake_key, fake_pk) = keygen(&dir2, "fake.key");
    let (_b2, b2_pk) = keygen(&dir2, "b2.key");
    let vault2 = dir2.join("vault.json");
    let vs2 = vault2.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs2, "--vault-id", "vault-oak-42", "--controller-pubkey", &fake_pk]);
    let f0 = title_anchor(&vs2);
    run_okv(title_transfer_args(&vs2, &fake_key, &b2_pk, "250000", "4000", &f0, ""));
    let att2 = dir2.join("title.json");
    let (_b2k, _) = (b2_pk.clone(), ());
    // export needs current controller key; b2 key file is in dir2 as b2.key? keygen name was b2.key for _b2
    run_ok(&["export", "--vault", &vs2, "--controller-key", dir2.join("b2.key").to_str().unwrap(), "--out", att2.to_str().unwrap()]);
    let f1 = title_anchor(&vs2);
    { let mut v = verify_title_args(att2.to_str().unwrap(), &f1, ""); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn json_parser_rejects_leading_zero_surrogates_controls_and_dup_decoded() {
    let fx = build_fixture();
    // leading-zero integer
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "lz.json", fx.attestation_text.replacen("\"v\":1", "\"v\":01", 1))]);
    // unpaired high surrogate in a string value
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "surr.json", fx.attestation_text.replacen("vault-oak-42", "\\ud800x", 1))]);
    // unpaired low surrogate
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "surr2.json", fx.attestation_text.replacen("vault-oak-42", "\\udc00x", 1))]);
    // unescaped control character inside a string
    let mut ctrl = fx.attestation_text.replacen("vault-oak-42", "vault\u{1}oak", 1);
    assert_ne!(ctrl, fx.attestation_text);
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "ctrl.json", std::mem::take(&mut ctrl))]);
    // duplicate key via decoded escape: \u0076 == "v"
    run_err(&["verify", "--attestation", &write_tampered(&fx.dir, "dupdec.json", fx.attestation_text.replacen("{\"v\":1,", "{\"v\":1,\"\\u0076\":1,", 1))]);
    // valid surrogate pair in an ignored extra field parses and verifies
    let with_pair = fx.attestation_text.replacen("{\"v\":1,", "{\"v\":1,\"note\":\"\\ud83d\\ude00\",", 1);
    assert_ne!(with_pair, fx.attestation_text);
    run_okv(verify_args(&write_tampered(&fx.dir, "pair.json", with_pair), &fx.anch, &fx.issuer_pk));
    let _ = fs::remove_dir_all(&fx.dir);
}

#[test]
fn warranty_chain_event_sig_binding_and_long_id_rejected() {
    let fx = build_fixture();
    // tamper a chain_events sig only (chain hash does not cover sig): must now fail
    // chain_events sigs appear after "chain_events"; flip a char in the first chain sig
    let marker = "\"chain_events\":[{\"event_id\":\"warranty-register-w-windows\",\"kind\":\"warranty_register/v1\",\"recorded_unix\":1000,\"sig\":\"";
    if let Some(pos) = fx.attestation_text.find(marker) {
        let sig_start = pos + marker.len();
        let mut t = fx.attestation_text.clone();
        let ch = t.as_bytes()[sig_start] as char;
        let repl = if ch == '0' { "1" } else { "0" };
        t.replace_range(sig_start..sig_start + 1, repl);
        run_errv(verify_args(&write_tampered(&fx.dir, "evsig.json", t), &fx.anch, &fx.issuer_pk));
    }
    // same binding for the passport-transfer chain event sig
    let tmarker = "\"kind\":\"passport_transfer/v1\",\"recorded_unix\":3000,\"sig\":\"";
    if let Some(pos) = fx.attestation_text.find(tmarker) {
        let sig_start = pos + tmarker.len();
        let mut t = fx.attestation_text.clone();
        let ch = t.as_bytes()[sig_start] as char;
        let repl = if ch == '0' { "1" } else { "0" };
        t.replace_range(sig_start..sig_start + 1, repl);
        run_errv(verify_args(&write_tampered(&fx.dir, "tevsig.json", t), &fx.anch, &fx.issuer_pk));
    }
    // long warranty id (101 chars) rejected before persisting; 100 chars accepted by parser layer via issue attempt on fresh passport
    let dir = temp_dir("longid");
    let (issuer_key, issuer_pk) = keygen(&dir, "issuer.key");
    let (_owner_key, owner_pk) = keygen(&dir, "owner.key");
    let terms = dir.join("terms.txt");
    fs::write(&terms, b"terms").unwrap();
    let passport = dir.join("passport.json");
    let ps = passport.to_str().unwrap().to_string();
    run_ok(&["passport-create", "--passport", &ps, "--property-ref", "vault-oak-42", "--owner-pubkey", &owner_pk]);
    run_err(&["warranty-issue", "--passport", &ps, "--issuer-key", &issuer_key, "--warranty-id", &"w".repeat(101), "--category", "hvac", "--start", "1000", "--expires", "9999999999", "--transferable", "true", "--terms-file", terms.to_str().unwrap()]);
    run_ok(&["warranty-issue", "--passport", &ps, "--issuer-key", &issuer_key, "--warranty-id", &"w".repeat(100), "--category", "hvac", "--start", "1000", "--expires", "9999999999", "--transferable", "true", "--terms-file", terms.to_str().unwrap()]);
    let att = dir.join("att.json");
    run_ok(&["export", "--passport", &ps, "--out", att.to_str().unwrap()]);
    let lp = warranty_anchor(&ps);
    run_okv(verify_args(att.to_str().unwrap(), &lp, &issuer_pk));
    let _ = fs::remove_dir_all(&fx.dir);
    let _ = fs::remove_dir_all(&dir);
}

fn array_inner(text: &str, key: &str) -> String {
    let needle = format!("\"{key}\":[");
    let s = text.find(&needle).unwrap() + needle.len();
    let e = text[s..].find(']').unwrap() + s;
    text[s..e].to_string()
}
fn replace_array(text: &str, key: &str, inner: &str) -> String {
    let needle = format!("\"{key}\":[");
    let s = text.find(&needle).unwrap() + needle.len();
    let e = text[s..].find(']').unwrap() + s;
    format!("{}{}]{}", &text[..s], inner, &text[e + 1..])
}
fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn pk(s: &str) -> [u8; 33] { hex_bytes(s).try_into().unwrap() }
fn json_num(text: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let s = text.find(&needle).unwrap() + needle.len();
    text[s..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap()
}
fn stripped_vault(text: &str) -> String {
    let vault_id = json_str(text, "vault_id");
    let genesis = pk(&json_str(text, "genesis_controller_pubkey"));
    let auth_inner = array_inner(text, "hold_authorities");
    let auth: Vec<[u8; 33]> = if auth_inner.trim().is_empty() { Vec::new() } else { auth_inner.split(',').map(|x| pk(x.trim().trim_matches('"'))).collect() };
    let t_inner = array_inner(text, "transfers");
    let transfers = if t_inner.trim().is_empty() { Vec::new() } else {
        let seg = &text[text.find("\"transfers\":[").unwrap()..];
        vec![mastercoin_escrow::TitleTransferRecord { from_pubkey: pk(&json_str(seg, "from_pubkey")), to_pubkey: pk(&json_str(seg, "to_pubkey")), price: json_num(seg, "price"), sale_unix: json_num(seg, "sale_unix"), sig: hex_bytes(&json_str(seg, "sig")) }]
    };
    let hashes = mastercoin_escrow::compute_title_chain_hashes(&vault_id, &genesis, &auth, &transfers, &[]).unwrap();
    let chain = hashes.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(",");
    replace_array(&replace_array(text, "legal_holds", ""), "chain_hashes", &chain)
}
fn held_vault(dir: &PathBuf) -> (String, String, String, String, String) {
    let (seller_key, seller_pk) = keygen(dir, "seller.key");
    let (buyer_key, buyer_pk) = keygen(dir, "buyer.key");
    let (_third_key, third_pk) = keygen(dir, "third.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &buyer_pk]);
    let a0 = title_anchor(&vs);
    run_okv(title_transfer_args(&vs, &seller_key, &buyer_pk, "250000", "4000", &a0, &buyer_pk));
    run_ok(&["title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order", "--placed-by-key", &buyer_key, "--placed-unix", "5000"]);
    (vs, seller_key, buyer_key, seller_pk, third_pk)
}

#[test]
fn finding1_deleted_hold_blocks_transfer_even_with_recomputed_chain() {
    let dir = temp_dir("finding1");
    let (vs, _sk, buyer_key, _spk, third_pk) = held_vault(&dir);
    let anchor_hold = title_anchor(&vs);
    let original = fs::read_to_string(&vs).unwrap();
    // Deleting legal_holds while chain_hashes still commit to the hold.
    let deleted = replace_array(&original, "legal_holds", "");
    fs::write(&vs, &deleted).unwrap();
    let buyer_pk = json_str(&original, "controller_pubkey");
    run_errv(title_transfer_args(&vs, &buyer_key, &third_pk, "1", "6000", &anchor_hold, &buyer_pk));
    // Recomputed-chain stripping: self-consistent chain without the hold.
    // Attacker re-mints a payload AND a tx from the stripped file; both fail
    // against the independently pinned hold anchor / authorities.
    fs::write(&vs, stripped_vault(&original)).unwrap();
    run_err(&["title-transfer", "--vault", &vs, "--controller-key", &buyer_key, "--new-controller", &third_pk, "--price", "1", "--sale-unix", "6000"]);
    run_errv(title_transfer_args(&vs, &buyer_key, &third_pk, "1", "6000", &anchor_hold, &buyer_pk));
    let reminted = title_anchor(&vs);
    run_err(&["title-transfer", "--vault", &vs, "--controller-key", &buyer_key, "--new-controller", &third_pk, "--price", "1", "--sale-unix", "6000", "--anchor-payload", &reminted.payload, "--expected-hold-authorities", &buyer_pk]);
    // stripped chain presented with its own re-minted tx but pinned to the
    // trusted hold head: pinned txid mismatch / root mismatch fails
    { let mut v = title_transfer_args(&vs, &buyer_key, &third_pk, "1", "6000", &reminted, &buyer_pk); v[16] = anchor_hold.txid.clone(); run_errv(v); }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn finding2_empty_chain_and_pin_only_false_hold_fail_closed() {
    let dir = temp_dir("finding2");
    let (vs, _sk, buyer_key, seller_pk, _tpk) = held_vault(&dir);
    let anchor_hold = title_anchor(&vs);
    let original = fs::read_to_string(&vs).unwrap();
    let att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", att.to_str().unwrap()]);
    // Emptying chain_hashes must not bypass export's deletion check.
    fs::write(&vs, replace_array(&original, "chain_hashes", "")).unwrap();
    run_err(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", dir.join("x.json").to_str().unwrap()]);
    // A re-signed legal_hold:false attestation from a stripped vault is
    // rejected pin-only and against the trusted hold anchor.
    fs::write(&vs, stripped_vault(&original)).unwrap();
    let att2 = dir.join("title2.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", att2.to_str().unwrap()]);
    assert!(fs::read_to_string(&att2).unwrap().contains("\"legal_hold\":false"));
    run_err(&["verify-title", "--attestation", att2.to_str().unwrap(), "--expected-genesis-pubkey", &seller_pk]);
    { let buyer_pk = json_str(&fs::read_to_string(&vs).unwrap(), "controller_pubkey"); let mut v = verify_title_args(att2.to_str().unwrap(), &anchor_hold, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn finding3_genesis_pubkey_is_not_an_anchor_and_stale_replay_fails() {
    let dir = temp_dir("finding3");
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &buyer_pk]);
    let a0 = title_anchor(&vs);
    run_okv(title_transfer_args(&vs, &seller_key, &buyer_pk, "250000", "4000", &a0, &buyer_pk));
    let stale = dir.join("stale.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", stale.to_str().unwrap()]);
    let stale_anchor = title_anchor(&vs);
    run_ok(&["title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order", "--placed-by-key", &buyer_key, "--placed-unix", "5000"]);
    let current = title_anchor(&vs);
    // Genesis pubkey alone never verifies, even for the honest stale file.
    run_err(&["verify-title", "--attestation", stale.to_str().unwrap(), "--expected-genesis-pubkey", &seller_pk]);
    // Stale replay against the current anchor fails.
    { let mut v = verify_title_args(stale.to_str().unwrap(), &current, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    // Stale replay with its own older anchor tx also fails against the pinned current head
    { let mut v = verify_title_args(stale.to_str().unwrap(), &stale_anchor, &buyer_pk); v[8] = current.txid.clone(); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_errv(v); }
    // Honest current attestation verifies with anchor + genesis pin.
    let att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", att.to_str().unwrap()]);
    { let mut v = verify_title_args(att.to_str().unwrap(), &current, &buyer_pk); v.extend(["--expected-genesis-pubkey".into(), seller_pk.clone()]); run_okv(v); }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redesign_authority_roles_missing_sig_and_warranty_claim_drop_fail() {
    // Title: hold signed by authority verifies; holder/wrong-role/missing sig fail
    let dir = temp_dir("roles");
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (authority_key, authority_pk) = keygen(&dir, "authority.key");
    let (_buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &authority_pk]);
    // holder (seller) is not the hold authority
    run_err(&["title-hold", "--vault", &vs, "--hold-id", "h0", "--reason", "court-order", "--placed-by-key", &seller_key, "--placed-unix", "5000"]);
    run_ok(&["title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order", "--placed-by-key", &authority_key, "--placed-unix", "5000"]);
    let att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &seller_key, "--out", att.to_str().unwrap()]);
    let text = fs::read_to_string(&att).unwrap();
    let anch = title_anchor(&vs);
    run_okv(verify_title_args(att.to_str().unwrap(), &anch, &authority_pk));
    // wrong independently-configured authority (the holder) fails the pin
    run_errv(verify_title_args(att.to_str().unwrap(), &anch, &seller_pk));
    // missing hold signature (legacy unsigned hold) fails
    let holds_pos = text.find("\"legal_holds\"").unwrap();
    let sig_marker = "\"sig\":\"";
    let sp = holds_pos + text[holds_pos..].find(sig_marker).unwrap() + sig_marker.len();
    let se = sp + text[sp..].find('"').unwrap();
    let unsigned = format!("{}{}", &text[..sp], &text[se..]);
    run_errv(verify_title_args(&write_tampered(&dir, "unsigned.json", unsigned), &anch, &authority_pk));
    // hold re-attributed to the holder key fails ECDSA (sig binds placed_by)
    let placed_marker = "\"placed_by\":\"";
    let pp = holds_pos + text[holds_pos..].find(placed_marker).unwrap() + placed_marker.len();
    let forged_role = format!("{}{}{}", &text[..pp], seller_pk, &text[pp + 66..]);
    run_errv(verify_title_args(&write_tampered(&dir, "role.json", forged_role), &anch, &authority_pk));
    // sig reused for another title fails: same attestation, wrong property pin
    { let mut v = verify_title_args(att.to_str().unwrap(), &anch, &authority_pk); v.extend(["--expected-property-ref".into(), "other-title".into()]); run_errv(v); }
    let _ = buyer_pk;
    // Warranty: holder cannot record a claim; dropped-claim replay fails vs pinned head
    let (issuer_key, issuer_pk) = keygen(&dir, "issuer.key");
    let (owner_key, owner_pk) = keygen(&dir, "owner.key");
    let terms = dir.join("terms.txt");
    fs::write(&terms, b"terms").unwrap();
    let passport = dir.join("passport.json");
    let ps = passport.to_str().unwrap().to_string();
    run_ok(&["passport-create", "--passport", &ps, "--property-ref", "vault-oak-42", "--owner-pubkey", &owner_pk]);
    run_ok(&["warranty-issue", "--passport", &ps, "--issuer-key", &issuer_key, "--warranty-id", "w1", "--category", "hvac", "--start", "1000", "--expires", "9999999999", "--transferable", "true", "--terms-file", terms.to_str().unwrap()]);
    // pre-claim (attacker snapshot used to "drop" the claim later)
    let pre_att = dir.join("pre.json");
    run_ok(&["export", "--passport", &ps, "--out", pre_att.to_str().unwrap()]);
    run_ok(&["anchor-tx", "--passport", &ps, "--epoch-seq", "3"]);
    let pre_out = run_ok(&["anchor-tx", "--passport", &ps, "--epoch-seq", "3"]);
    let pre_anch = Anch { tx_hex: json_str(&pre_out, "tx_hex"), txid: json_str(&pre_out, "txid"), payload: json_str(&pre_out, "dcan_payload_hex") };
    // holder/owner key cannot sign a warrantor claim
    run_err(&["warranty-claim", "--passport", &ps, "--issuer-key", &owner_key, "--warranty-id", "w1", "--now", "2000"]);
    run_ok(&["warranty-claim", "--passport", &ps, "--issuer-key", &issuer_key, "--warranty-id", "w1", "--now", "2000"]);
    let cur_att = dir.join("cur.json");
    run_ok(&["export", "--passport", &ps, "--out", cur_att.to_str().unwrap()]);
    let cur_out = run_ok(&["anchor-tx", "--passport", &ps, "--epoch-seq", "4"]);
    let cur_anch = Anch { tx_hex: json_str(&cur_out, "tx_hex"), txid: json_str(&cur_out, "txid"), payload: json_str(&cur_out, "dcan_payload_hex") };
    run_okv(verify_args(cur_att.to_str().unwrap(), &cur_anch, &issuer_pk));
    // wrong warrantor pin (holder key) fails
    run_errv(verify_args(cur_att.to_str().unwrap(), &cur_anch, &owner_pk));
    // dropped-claim attestation + its own re-minted anchor fails vs pinned current head
    { let mut v = verify_args(pre_att.to_str().unwrap(), &pre_anch, &issuer_pk); v[8] = cur_anch.txid.clone(); run_errv(v); }
    // current attestation against the stale pre-claim anchor fails
    run_errv(verify_args(cur_att.to_str().unwrap(), &pre_anch, &issuer_pk));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redesign_anchor_chain_append_only_and_ambiguous_tx_fail() {
    let dir = temp_dir("chain");
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let vault = dir.join("vault.json");
    let vs = vault.to_str().unwrap().to_string();
    run_ok(&["vault-create", "--vault", &vs, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &buyer_pk]);
    let g = title_anchor_ep(&vs, "1", None);
    let snap_g = chain_hashes_of(&vs);
    run_okv(title_transfer_args(&vs, &seller_key, &buyer_pk, "250000", "4000", &g, &buyer_pk));
    let a2 = title_anchor_ep(&vs, "2", Some(&g.txid));
    let snap_2 = chain_hashes_of(&vs);
    run_ok(&["title-hold", "--vault", &vs, "--hold-id", "hold-1", "--reason", "court-order", "--placed-by-key", &buyer_key, "--placed-unix", "5000"]);
    let a3 = title_anchor_ep(&vs, "3", Some(&a2.txid));
    let snap_3 = chain_hashes_of(&vs);
    let att = dir.join("title.json");
    run_ok(&["export", "--vault", &vs, "--controller-key", &buyer_key, "--out", att.to_str().unwrap()]);
    let att_s = att.to_str().unwrap().to_string();
    let entry = |a: &Anch, prev: &str, snap: &Vec<String>| format!("{{\"txid\":\"{}\",\"tx_hex\":\"{}\",\"prev_txid\":\"{}\",\"chain_hashes\":[{}]}}", a.txid, a.tx_hex, prev, snap.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(","));
    let good = format!("[{},{},{}]", entry(&g, "", &snap_g), entry(&a2, &g.txid, &snap_2), entry(&a3, &a2.txid, &snap_3));
    let chain_file = dir.join("chain.json");
    fs::write(&chain_file, &good).unwrap();
    let chain_s = chain_file.to_str().unwrap().to_string();
    let mut v = verify_title_args(&att_s, &a3, &buyer_pk);
    v.extend(["--anchor-chain".into(), chain_s.clone(), "--pinned-genesis-anchor-txid".into(), g.txid.clone()]);
    run_okv(v.clone());
    // broken previous-anchor link
    let broken = good.replacen(&format!("\"prev_txid\":\"{}\"", a2.txid), "\"prev_txid\":\"0000000000000000000000000000000000000000000000000000000000000000\"", 1);
    fs::write(&chain_file, &broken).unwrap();
    run_errv(v.clone());
    // omitted middle anchor
    let omitted = format!("[{},{}]", entry(&g, "", &snap_g), entry(&a3, &a2.txid, &snap_3));
    fs::write(&chain_file, &omitted).unwrap();
    run_errv(v.clone());
    // reordered anchors
    let reordered = format!("[{},{},{}]", entry(&a2, &g.txid, &snap_2), entry(&g, "", &snap_g), entry(&a3, &a2.txid, &snap_3));
    fs::write(&chain_file, &reordered).unwrap();
    run_errv(v.clone());
    // rollback: current attestation claimed against the older a2 head
    run_errv(verify_title_args(&att_s, &a2, &buyer_pk));
    let _ = fs::remove_dir_all(&dir);
}
