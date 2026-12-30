//! SR-2 (#482, #714): `pq-bind` refuses when its WOTS+ leaf registry has gone
//! missing, and `pq-rotate` spends the new key's leaf in the NEW key's registry.
//! The `bypass714_*` cases revive the remaining #714 CLI tests not already on
//! `main` (second-role bind at one leaf, same-outcome oracle replay).
//! #932 B-1..B-4: every WOTS+ signing command pins its leaf, `pq-rotate` never
//! recreates a missing prev registry, a DLC outcome typo does not burn `R_O`,
//! and guarded APIs refuse stores bound to a different key.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-wot")
}

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("mc-sr2wot-{}-{}-{}", name, std::process::id(), ns));
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(bin()).args(args).output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle).unwrap() + needle.len();
    let end = json[start..].find('"').unwrap() + start;
    json[start..end].to_string()
}

struct Fixture {
    dir: PathBuf,
    wif_file: PathBuf,
    pubkey: String,
}

fn fixture(name: &str) -> Fixture {
    let dir = temp_dir(name);
    let (ok, out, err) = run(&["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {err}");
    let wif_file = dir.join("id.wif");
    fs::write(&wif_file, format!("{}\n", field(&out, "wif"))).unwrap();
    Fixture {
        pubkey: field(&out, "pubkey"),
        dir,
        wif_file,
    }
}

fn bind(fx: &Fixture, seed: &PathBuf, leaf: &str, ts: &str, create: bool) -> (bool, String, String) {
    let mut args = vec!["pq-bind"];
    if create {
        args.push("--create-pq-registry");
    }
    args.extend([
        "--wif-file",
        fx.wif_file.to_str().unwrap(),
        "--pq-seed-file",
        seed.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        leaf,
        "--role",
        "arbiter",
        "--timestamp",
        ts,
    ]);
    run(&args)
}

#[test]
fn pq_bind_refuses_when_its_registry_has_gone_missing() {
    let fx = fixture("missing");
    let seed = fx.dir.join("pq.seed");
    fs::write(&seed, format!("{}\n", "11".repeat(32))).unwrap();
    let (ok, out, err) = bind(&fx, &seed, "0", "1700000100", true);
    assert!(ok, "initial bind: {err}");
    let root = field(&out, "pq_root");
    let registry = fx.dir.join(format!("wots-leaf-registry-{root}.wal"));
    assert!(registry.exists(), "bind must create canonical registry");
    fs::remove_file(&registry).unwrap();
    // A fresh leaf must still refuse: recreating empty would resurrect leaf 0.
    let (ok, _, err) = bind(&fx, &seed, "1", "1700000200", false);
    assert!(!ok, "missing registry must refuse pq-bind: {err}");
    assert!(err.contains("missing"), "stderr: {err}");
    assert!(!registry.exists(), "pq-bind must not silently recreate the registry");
    let _ = fs::remove_dir_all(&fx.dir);
}

#[test]
fn pq_rotate_spends_the_leaf_of_the_new_key() {
    let fx = fixture("rotate");
    let prev_seed = fx.dir.join("prev.seed");
    let new_seed = fx.dir.join("new.seed");
    fs::write(&prev_seed, format!("{}\n", "11".repeat(32))).unwrap();
    fs::write(&new_seed, format!("{}\n", "22".repeat(32))).unwrap();
    let (ok, _, err) = bind(&fx, &prev_seed, "0", "1700000100", true);
    assert!(ok, "prev bind: {err}");
    let (ok, rot, err) = run(&[
        "pq-rotate",
        "--create-pq-registry",
        "--pubkey",
        &fx.pubkey,
        "--prev-pq-seed-file",
        prev_seed.to_str().unwrap(),
        "--prev-pq-height",
        "2",
        "--prev-pq-leaf",
        "1",
        "--new-pq-seed-file",
        new_seed.to_str().unwrap(),
        "--new-pq-height",
        "2",
        "--new-pq-leaf",
        "0",
        "--role",
        "arbiter",
        "--timestamp",
        "1700000300",
    ]);
    assert!(ok, "rotate: {err}");
    let new_root = field(&rot, "pq_root");
    let new_registry = fx.dir.join(format!("wots-leaf-registry-{new_root}.wal"));
    assert!(new_registry.exists(), "rotate must use the new key's registry");
    // The new key's leaf 0 is spent by the rotation: binding a different digest
    // (different timestamp) at that leaf through the new seed must refuse.
    let (ok, _, err) = bind(&fx, &new_seed, "0", "1700000400", false);
    assert!(!ok, "new leaf 0 must be spent by the rotation: {err}");
    assert!(err.contains("already pinned"), "stderr: {err}");
    // Control: a fresh leaf of the new key still binds.
    let (ok, _, err) = bind(&fx, &new_seed, "1", "1700000400", false);
    assert!(ok, "fresh new leaf must bind: {err}");
    let _ = fs::remove_dir_all(&fx.dir);
}

fn keygen_pubkey() -> String {
    let (ok, out, err) = run(&["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {err}");
    field(&out, "pubkey")
}

// B-1: a leaf pinned by pq-bind must not be re-signable via pq-vouch,
// pq-revoke, bond-delegate or bond-revoke, and each of those commands must
// itself pin (a second, different message at its leaf refuses).
#[test]
fn pq_bind_leaf_cannot_be_reused_via_vouch_revoke_or_bond_commands() {
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::{Address, Network};

    let fx = fixture("b1");
    let subject = keygen_pubkey();
    let seed = fx.dir.join("pq.seed");
    fs::write(&seed, format!("{}\n", "11".repeat(32))).unwrap();
    let seed_s = seed.to_str().unwrap().to_string();
    let wif_s = fx.wif_file.to_str().unwrap().to_string();
    let (ok, _, err) = bind(&fx, &seed, "0", "1700000100", true);
    assert!(ok, "bind leaf 0: {err}");

    let vouch = |leaf: &str, ts: &str| {
        run(&[
            "pq-vouch", "--wif-file", &wif_s, "--pq-seed-file", &seed_s,
            "--pq-height", "2", "--pq-leaf", leaf, "--subject", &subject,
            "--role", "seller", "--weight", "50", "--timestamp", ts,
        ])
    };
    let revoke = |leaf: &str, ts: &str| {
        run(&[
            "pq-revoke", "--wif-file", &wif_s, "--pq-seed-file", &seed_s,
            "--pq-height", "2", "--pq-leaf", leaf, "--subject", &subject,
            "--role", "seller", "--reason", "drill", "--timestamp", ts,
        ])
    };
    let wif_text = fs::read_to_string(&fx.wif_file).unwrap();
    let sk = SecretKey::from_wif(wif_text.trim()).unwrap();
    let bond_addr =
        Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest).encode();
    let delegate = |leaf: &str, ts: &str| {
        run(&[
            "bond-delegate", "--wif-file", &wif_s, "--pq-seed-file", &seed_s,
            "--pq-height", "2", "--pq-leaf", leaf, "--network", "regtest",
            "--bond-address", &bond_addr, "--operator", &subject,
            "--role", "pool_operator", "--share-bps", "5000", "--timestamp", ts,
        ])
    };
    let bond_revoke = |leaf: &str, ts: &str| {
        run(&[
            "bond-revoke", "--bond-pubkey", &fx.pubkey, "--pq-seed-file", &seed_s,
            "--pq-height", "2", "--pq-leaf", leaf, "--network", "regtest",
            "--bond-address", &bond_addr, "--operator", &subject,
            "--role", "pool_operator", "--timestamp", ts,
        ])
    };

    // Cross-command: leaf 0 is spent by pq-bind; all four must refuse it.
    for (name, (ok, _, err)) in [
        ("pq-vouch", vouch("0", "1700000200")),
        ("pq-revoke", revoke("0", "1700000200")),
        ("bond-delegate", delegate("0", "1700000200")),
        ("bond-revoke", bond_revoke("0", "1700000200")),
    ] {
        assert!(!ok, "{name} must refuse leaf 0 pinned by pq-bind: {err}");
        assert!(err.contains("already pinned"), "{name} stderr: {err}");
    }
    // Each command pins its own leaf: first use ok, second message refuses.
    let (ok, _, err) = vouch("1", "1700000200");
    assert!(ok, "vouch leaf 1: {err}");
    let (ok, _, err) = vouch("1", "1700000201");
    assert!(!ok && err.contains("already pinned"), "vouch reuse: {err}");
    let (ok, _, err) = revoke("2", "1700000200");
    assert!(ok, "revoke leaf 2: {err}");
    let (ok, _, err) = revoke("2", "1700000201");
    assert!(!ok && err.contains("already pinned"), "revoke reuse: {err}");
    let (ok, _, err) = delegate("3", "1700000200");
    assert!(ok, "delegate leaf 3: {err}");
    let (ok, _, err) = bond_revoke("3", "1700000300");
    assert!(!ok && err.contains("already pinned"), "bond cross reuse: {err}");
    // Inline seed without an explicit registry must refuse, not sign store-free.
    let (ok, _, err) = run(&[
        "pq-vouch", "--wif-file", &wif_s, "--pq-seed-hex", &"11".repeat(32),
        "--pq-height", "2", "--pq-leaf", "1", "--subject", &subject,
        "--role", "seller", "--weight", "50", "--timestamp", "1700000200",
    ]);
    assert!(!ok && err.contains("--pq-registry"), "inline seed: {err}");
    let _ = fs::remove_dir_all(&fx.dir);
}

// B-2: pq-rotate --create-*-registry must never recreate a missing prev WAL.
#[test]
fn pq_rotate_refuses_when_prev_registry_missing_despite_create_flag() {
    let fx = fixture("b2");
    let prev_seed = fx.dir.join("prev.seed");
    let new_seed = fx.dir.join("new.seed");
    fs::write(&prev_seed, format!("{}\n", "11".repeat(32))).unwrap();
    fs::write(&new_seed, format!("{}\n", "22".repeat(32))).unwrap();
    let (ok, out, err) = bind(&fx, &prev_seed, "0", "1700000100", true);
    assert!(ok, "prev bind: {err}");
    let prev_root = field(&out, "pq_root");
    let prev_registry = fx.dir.join(format!("wots-leaf-registry-{prev_root}.wal"));
    fs::remove_file(&prev_registry).unwrap();

    for create_flag in ["--create-pq-registry", "--create-new-pq-registry"] {
        let (ok, _, err) = run(&[
            "pq-rotate", create_flag, "--pubkey", &fx.pubkey,
            "--prev-pq-seed-file", prev_seed.to_str().unwrap(),
            "--prev-pq-height", "2", "--prev-pq-leaf", "0",
            "--new-pq-seed-file", new_seed.to_str().unwrap(),
            "--new-pq-height", "2", "--new-pq-leaf", "0",
            "--role", "arbiter", "--timestamp", "1700000300",
        ]);
        assert!(!ok, "rotate with missing prev WAL must refuse ({create_flag}): {err}");
        assert!(err.contains("missing"), "stderr: {err}");
        assert!(!prev_registry.exists(), "prev WAL must not be recreated");
    }
    let _ = fs::remove_dir_all(&fx.dir);
}

// B-4: guarded rotation refuses wrong/unbound stores and validates pure
// inputs before pinning, so rejected attempts burn no leaf.
#[test]
fn guarded_rotation_validates_before_pinning_and_checks_store_binding() {
    use mastercoin_escrow::{PqIdentityBinding, WotRole};
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::pq_hash::HashMerkleKeypair;
    use mastercoin_wire::single_use::{SingleUseStore, WotsLeafKey};
    use mastercoin_wire::Network;

    let dir = temp_dir("b4");
    let sk1 = SecretKey::from_bytes([0x71; 32], Network::Regtest).unwrap();
    let sk2 = SecretKey::from_bytes([0x72; 32], Network::Regtest).unwrap();
    let kp1 = HashMerkleKeypair::from_seed([0xf1; 32], 2).unwrap();
    let kp2 = HashMerkleKeypair::from_seed([0xf2; 32], 2).unwrap();
    let s1 = SingleUseStore::create_for_pq_root(dir.join("s1.wal"), kp1.root()).unwrap();
    let s2 = SingleUseStore::create_for_pq_root(dir.join("s2.wal"), kp2.root()).unwrap();
    let unbound = SingleUseStore::create(dir.join("unbound.wal")).unwrap();
    let pk1 = sk1.compressed_pubkey();
    let rot = |ps: &SingleUseStore, ns: &SingleUseStore, pk: [u8; 33],
               sk: Option<&SecretKey>, prev: &HashMerkleKeypair,
               new: &HashMerkleKeypair, new_leaf: u32, ts: u64| {
        PqIdentityBinding::create_rotation_at_leaves_guarded_two_stores(
            ps, ns, pk, sk, prev, 0, new, new_leaf, WotRole::Arbiter, ts,
        )
    };
    // Same root, mismatched identity key, out-of-range leaf: all refuse pre-pin.
    assert!(rot(&s1, &s1, pk1, None, &kp1, &kp1, 0, 100).is_err());
    assert!(rot(&s1, &s2, pk1, Some(&sk2), &kp1, &kp2, 0, 101).is_err());
    assert!(rot(&s1, &s2, pk1, None, &kp1, &kp2, 99, 102).is_err());
    // Same store twice / wrong or unbound store on either side: the binding
    // check refuses, for the prev store as well as the new store.
    for (ps, ns) in [(&s1, &s1), (&unbound, &s2), (&s2, &s2), (&s1, &unbound)] {
        let e = rot(ps, ns, pk1, None, &kp1, &kp2, 0, 200).unwrap_err();
        assert!(e.contains("not bound"), "err: {e}");
    }
    assert!(s2.claim_pin_digest(WotsLeafKey::new(kp1.root(), 0), [9u8; 32]).is_err());
    let e = PqIdentityBinding::create_initial_at_leaf_guarded(
        &unbound, &sk1, &kp1, 1, WotRole::Arbiter, 300,
    )
    .unwrap_err();
    assert!(e.contains("not bound"), "err: {e}");
    // A new leaf already pinned to a foreign digest must also refuse before
    // the prev leaf is touched.
    assert!(s2
        .claim_pin_digest(WotsLeafKey::new(kp2.root(), 0), [9u8; 32])
        .is_ok());
    let e = rot(&s1, &s2, pk1, None, &kp1, &kp2, 0, 202).unwrap_err();
    assert!(e.contains("already pinned"), "err: {e}");
    // Control at a DIFFERENT timestamp (a different digest): the valid
    // rotation still succeeds, proving none of the refused attempts above
    // burned prev leaf 0. Reusing ts=200 here would pass vacuously through
    // the same-digest idempotent retry if a refused call had pinned it.
    let rotated = rot(&s1, &s2, pk1, None, &kp1, &kp2, 1, 201);
    assert!(rotated.is_ok(), "control rotation: {:?}", rotated.err());
    // B-1/M1: the successful rotation pinned prev leaf 0 in the PREV store.
    // A second rotation from that leaf to a fresh key, and an initial bind
    // at that leaf, must both refuse. Deleting the prev-store pin in
    // create_rotation_at_leaves_guarded_two_stores makes both succeed.
    let kp3 = HashMerkleKeypair::from_seed([0xf3; 32], 2).unwrap();
    let s3 = SingleUseStore::create_for_pq_root(dir.join("s3.wal"), kp3.root()).unwrap();
    let e = PqIdentityBinding::create_rotation_at_leaves_guarded_two_stores(
        &s1, &s3, pk1, None, &kp1, 0, &kp3, 0, WotRole::Arbiter, 203,
    )
    .unwrap_err();
    assert!(e.contains("already pinned"), "second rotation err: {e}");
    let e = PqIdentityBinding::create_initial_at_leaf_guarded(
        &s1, &sk1, &kp1, 0, WotRole::Arbiter, 204,
    )
    .unwrap_err();
    assert!(e.contains("already pinned"), "bind at rotated leaf err: {e}");
    assert!(PqIdentityBinding::create_initial_at_leaf_guarded(
        &s1, &sk1, &kp1, 1, WotRole::Arbiter, 301,
    )
    .is_ok());
    let _ = fs::remove_dir_all(&dir);
}

// B-3/B-4: an undeclared outcome must not burn R_O, and sign_guarded refuses
// a nonce registry bound to a different (or no) oracle key.
#[test]
fn dlc_sign_guarded_typo_outcome_does_not_burn_nonce() {
    use mastercoin_escrow::dlc::{OracleAnnouncement, OracleAttestation};
    use mastercoin_tx::crypto::{secp_point_from_scalar, SecretKey};
    use mastercoin_wire::single_use::SingleUseStore;
    use mastercoin_wire::Network;

    let dir = temp_dir("b3");
    let mut kb = [0u8; 32];
    kb[31] = 41;
    let oracle_sk = SecretKey::from_bytes(kb, Network::Regtest).unwrap();
    let mut rb = [0u8; 32];
    rb[0] = 0x55;
    rb[31] = 42;
    let ann = OracleAnnouncement {
        oracle_pubkey: oracle_sk.compressed_pubkey(),
        nonce_pubkey: secp_point_from_scalar(&rb).unwrap(),
        event_id: "ev-1".to_string(),
        outcomes: vec!["ALICE".to_string(), "BOB".to_string()],
        maturity_height: 500,
    };
    let store =
        SingleUseStore::create_for_issuer(dir.join("oracle.wal"), ann.oracle_pubkey).unwrap();
    // Typo first: refuses without burning; the real outcome then succeeds.
    let e = OracleAttestation::sign_guarded(&store, &ann, &rb, &oracle_sk, "ALICEE")
        .unwrap_err();
    assert!(e.contains("not declared"), "err: {e}");
    assert!(OracleAttestation::sign_guarded(&store, &ann, &rb, &oracle_sk, "ALICE").is_ok());
    // Second outcome under the same R_O refuses (burn is real after success).
    let e = OracleAttestation::sign_guarded(&store, &ann, &rb, &oracle_sk, "BOB").unwrap_err();
    assert!(e.contains("already burned"), "err: {e}");
    // Wrong-issuer and unbound registries refuse before any burn.
    let mut kb2 = [0u8; 32];
    kb2[31] = 43;
    let other_pk = SecretKey::from_bytes(kb2, Network::Regtest)
        .unwrap()
        .compressed_pubkey();
    let wrong = SingleUseStore::create_for_issuer(dir.join("wrong.wal"), other_pk).unwrap();
    let unbound = SingleUseStore::create(dir.join("unbound.wal")).unwrap();
    for s in [&wrong, &unbound] {
        let e = OracleAttestation::sign_guarded(s, &ann, &rb, &oracle_sk, "ALICE").unwrap_err();
        assert!(e.contains("not bound"), "err: {e}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn dlc_sign_guarded_refuses_nonce_reuse_after_live_handle_rollback_or_symlink() {
    use mastercoin_escrow::dlc::{OracleAnnouncement, OracleAttestation};
    use mastercoin_tx::crypto::{secp_point_from_scalar, SecretKey};
    use mastercoin_wire::single_use::SingleUseStore;
    use mastercoin_wire::Network;

    let dir = temp_dir("nonce-rollback");
    let mut kb = [0u8; 32];
    kb[31] = 51;
    let oracle_sk = SecretKey::from_bytes(kb, Network::Regtest).unwrap();
    let mut rb = [0u8; 32];
    rb[0] = 0x55;
    rb[31] = 52;
    let ann = OracleAnnouncement {
        oracle_pubkey: oracle_sk.compressed_pubkey(),
        nonce_pubkey: secp_point_from_scalar(&rb).unwrap(),
        event_id: "ev-rollback".to_string(),
        outcomes: vec!["ALICE".to_string(), "BOB".to_string()],
        maturity_height: 500,
    };
    let path = dir.join("oracle.wal");
    let store = SingleUseStore::create_for_issuer(&path, ann.oracle_pubkey).unwrap();
    let rollback = fs::read(&path).unwrap();
    assert!(OracleAttestation::sign_guarded(&store, &ann, &rb, &oracle_sk, "ALICE").is_ok());
    fs::remove_file(&path).unwrap();
    fs::write(&path, &rollback).unwrap();
    let e = OracleAttestation::sign_guarded(&store, &ann, &rb, &oracle_sk, "BOB").unwrap_err();
    assert!(
        !e.is_empty(),
        "live oracle handle must refuse signing after snapshot rollback"
    );

    let path2 = dir.join("oracle2.wal");
    let store2 = SingleUseStore::create_for_issuer(&path2, ann.oracle_pubkey).unwrap();
    assert!(OracleAttestation::sign_guarded(&store2, &ann, &rb, &oracle_sk, "ALICE").is_ok());
    drop(store2);
    let store2 = SingleUseStore::open_for_issuer(&path2, ann.oracle_pubkey).unwrap();
    let e = OracleAttestation::sign_guarded(&store2, &ann, &rb, &oracle_sk, "BOB").unwrap_err();
    assert!(e.contains("already burned"), "restart err: {e}");

    let real = dir.join("oracle2.real");
    fs::rename(&path2, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path2).unwrap();
    let e = OracleAttestation::sign_guarded(&store2, &ann, &rb, &oracle_sk, "BOB").unwrap_err();
    assert!(!e.is_empty(), "symlink replacement must refuse: {e}");
    let _ = fs::remove_dir_all(&dir);
}

// #714 case 6: pq-bind twice at one leaf with different roles (different
// digests) must refuse the second across separate process runs; the second
// role at a fresh leaf is the control.
#[test]
fn bypass714_pq_bind_second_role_same_leaf_refused_across_runs() {
    let fx = fixture("b714-bind-role");
    let seed = fx.dir.join("pq.seed");
    fs::write(&seed, format!("{}\n", "77".repeat(32))).unwrap();
    let bind_role = |leaf: &str, role: &str, create: bool| {
        let mut args = vec!["pq-bind"];
        if create {
            args.push("--create-pq-registry");
        }
        args.extend([
            "--wif-file",
            fx.wif_file.to_str().unwrap(),
            "--pq-seed-file",
            seed.to_str().unwrap(),
            "--pq-height",
            "2",
            "--pq-leaf",
            leaf,
            "--role",
            role,
            "--timestamp",
            "1700000100",
        ]);
        run(&args)
    };
    let (ok, _, err) = bind_role("0", "arbiter", true);
    assert!(ok, "first pq-bind must succeed: {err}");
    let (ok, _, err) = bind_role("0", "seller", false);
    assert!(
        !ok && err.contains("already pinned"),
        "second role at leaf 0 must be refused in a fresh process: {err}"
    );
    let (ok, _, err) = bind_role("1", "seller", false);
    assert!(ok, "control: second role at a fresh leaf must bind: {err}");
    let _ = fs::remove_dir_all(&fx.dir);
}

fn run_dlc(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_mastercoin-dlc"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

// #714 bypass: replaying the *same* oracle outcome is still a second
// issuance under one nonce, and a bit-flipped burn registry must fail closed
// rather than let an attestation slip out unburned (CLI, across runs).
#[test]
fn bypass714_oracle_same_outcome_replay_and_corrupt_registry_refused() {
    let dir = temp_dir("b714-oracle");
    let (ok, kg, err) = run_dlc(&["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {err}");
    let wif = field(&kg, "wif");
    let pubkey = field(&kg, "pubkey");
    let nonce = dir.join("n.nonce");
    let (ok, ann, err) = run_dlc(&[
        "oracle-announce",
        "--wif",
        &wif,
        "--nonce-out",
        nonce.to_str().unwrap(),
        "--event-id",
        "SR2-714",
        "--outcomes",
        "YES,NO",
        "--maturity-height",
        "100",
    ]);
    assert!(ok, "announce: {err}");
    let ann_p = dir.join("ann.json");
    fs::write(&ann_p, &ann).unwrap();
    let attest = |outcome: &str, create: bool| {
        let mut args = vec!["oracle-attest"];
        if create {
            args.push("--create-nonce-registry");
        }
        args.extend([
            "--wif",
            &wif,
            "--nonce-file",
            nonce.to_str().unwrap(),
            "--announcement-file",
            ann_p.to_str().unwrap(),
            "--outcome",
            outcome,
        ]);
        run_dlc(&args)
    };
    let (ok, _, err) = attest("YES", true);
    assert!(ok, "first attest must succeed: {err}");
    let (ok, _, err) = attest("YES", false);
    assert!(
        !ok && err.contains("already burned"),
        "same-outcome replay at one nonce must be refused: {err}"
    );
    // Corrupt one byte of the canonical burn registry: the next run must
    // fail closed, never sign past an unverifiable WAL.
    let registry = dir.join(format!("nonce-registry-{pubkey}.wal"));
    assert!(registry.exists(), "attest must create the canonical nonce registry");
    let mut bytes = fs::read(&registry).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&registry, &bytes).unwrap();
    let (ok, _, err) = attest("YES", false);
    assert!(!ok, "corrupt registry must refuse, stderr: {err}");
    assert!(!err.is_empty(), "corrupt registry refusal must explain itself");
    let _ = fs::remove_dir_all(&dir);
}

// #714 case 13 (the M1 mutation gap): pq-rotate pins the PREV key's leaf in
// the prev key's registry. After a rotation at prev leaf 1, a second
// rotation from that leaf, a pq-bind there, and a pq-vouch there must all
// refuse across separate process runs. Deleting the prev-store pin in
// create_rotation_at_leaves_guarded_two_stores makes all three succeed.
#[test]
fn bypass714_pq_rotate_refuses_a_second_message_at_the_prev_leaf() {
    let fx = fixture("b714-rotate-prev");
    let subject = keygen_pubkey();
    let prev_seed = fx.dir.join("prev.seed");
    let new_seed = fx.dir.join("new.seed");
    let third_seed = fx.dir.join("third.seed");
    fs::write(&prev_seed, format!("{}\n", "11".repeat(32))).unwrap();
    fs::write(&new_seed, format!("{}\n", "22".repeat(32))).unwrap();
    fs::write(&third_seed, format!("{}\n", "33".repeat(32))).unwrap();
    let (ok, _, err) = bind(&fx, &prev_seed, "0", "1700000100", true);
    assert!(ok, "prev bind: {err}");
    let rotate = |new_seed: &PathBuf, ts: &str, create: bool| {
        let mut args = vec!["pq-rotate"];
        if create {
            args.push("--create-pq-registry");
        }
        args.extend([
            "--pubkey", &fx.pubkey,
            "--prev-pq-seed-file", prev_seed.to_str().unwrap(),
            "--prev-pq-height", "2", "--prev-pq-leaf", "1",
            "--new-pq-seed-file", new_seed.to_str().unwrap(),
            "--new-pq-height", "2", "--new-pq-leaf", "0",
            "--role", "arbiter", "--timestamp", ts,
        ]);
        run(&args)
    };
    let (ok, _, err) = rotate(&new_seed, "1700000300", true);
    assert!(ok, "first rotate at prev leaf 1: {err}");
    // Second rotation from prev leaf 1 to a fresh key refuses.
    let (ok, _, err) = rotate(&third_seed, "1700000500", true);
    assert!(
        !ok && err.contains("already pinned"),
        "second rotate from prev leaf 1 must be refused: {err}"
    );
    // pq-bind at prev leaf 1 (a different digest) refuses.
    let (ok, _, err) = bind(&fx, &prev_seed, "1", "1700000400", false);
    assert!(
        !ok && err.contains("already pinned"),
        "pq-bind at the rotated prev leaf must be refused: {err}"
    );
    // pq-vouch at prev leaf 1 refuses.
    let (ok, _, err) = run(&[
        "pq-vouch", "--wif-file", fx.wif_file.to_str().unwrap(),
        "--pq-seed-file", prev_seed.to_str().unwrap(),
        "--pq-height", "2", "--pq-leaf", "1", "--subject", &subject,
        "--role", "seller", "--weight", "50", "--timestamp", "1700000400",
    ]);
    assert!(
        !ok && err.contains("already pinned"),
        "pq-vouch at the rotated prev leaf must be refused: {err}"
    );
    // Control: a fresh prev leaf still binds.
    let (ok, _, err) = bind(&fx, &prev_seed, "2", "1700000400", false);
    assert!(ok, "fresh prev leaf must bind: {err}");
    let _ = fs::remove_dir_all(&fx.dir);
}

// #714 case 10: pq-bind with an inline seed and an explicit registry pins
// across runs, so a second inline-seed bind at the same leaf refuses.
#[test]
fn bypass714_pq_bind_inline_seed_second_binding_refused() {
    let fx = fixture("b714-bind-inline");
    let registry = fx.dir.join("inline-bind.wal");
    let seed_hex = "77".repeat(32);
    let bind_inline = |role: &str, ts: &str, create: bool| {
        let mut args = vec!["pq-bind"];
        if create {
            args.push("--create-pq-registry");
        }
        args.extend([
            "--wif-file", fx.wif_file.to_str().unwrap(),
            "--pq-seed-hex", &seed_hex,
            "--pq-registry", registry.to_str().unwrap(),
            "--pq-height", "2", "--pq-leaf", "0",
            "--role", role, "--timestamp", ts,
        ]);
        run(&args)
    };
    let (ok, _, err) = bind_inline("arbiter", "1700000100", true);
    assert!(ok, "first inline-seed pq-bind must succeed: {err}");
    let (ok, _, err) = bind_inline("seller", "1700000100", false);
    assert!(
        !ok && err.contains("already pinned"),
        "second inline-seed pq-bind at leaf 0 must be refused: {err}"
    );
    let _ = fs::remove_dir_all(&fx.dir);
}

// #714 cases 2-5 at the CLI level: blind-sign refuses a copied nonce file
// (same folder and another folder), the negated nonce (n - k, the same
// x-coordinate), and a nonce registry deleted after first use.
#[test]
fn bypass714_blind_sign_copied_negated_and_missing_registry_refused() {
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::Network;

    let fx = fixture("b714-blind");
    let registry = fx.dir.join("blind-nonce.wal");
    // Deterministic nonce k = 42, plus its negation n - k under the
    // secp256k1 group order (same R x-coordinate, opposite sign).
    let mut kb = [0u8; 32];
    kb[31] = 42;
    let nonce_wif = SecretKey::from_bytes(kb, Network::Regtest).unwrap().to_wif();
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let mut neg = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = ORDER[i] as i16 - kb[i] as i16 - borrow;
        if d < 0 {
            neg[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            neg[i] = d as u8;
            borrow = 0;
        }
    }
    let neg_wif = SecretKey::from_bytes(neg, Network::Regtest).unwrap().to_wif();
    let nonce_file = fx.dir.join("nonce.wif");
    fs::write(&nonce_file, format!("{nonce_wif}\n")).unwrap();
    let copied = fx.dir.join("nonce-backup.wif");
    fs::copy(&nonce_file, &copied).unwrap();
    let other_dir = fx.dir.join("elsewhere");
    fs::create_dir_all(&other_dir).unwrap();
    let copied_elsewhere = other_dir.join("nonce.wif");
    fs::copy(&nonce_file, &copied_elsewhere).unwrap();

    let blind_sign = |nonce: &PathBuf, challenge: &str, create: bool| {
        let mut args = vec!["blind-sign"];
        if create {
            args.push("--create-nonce-registry");
        }
        args.extend([
            "--wif-file", fx.wif_file.to_str().unwrap(),
            "--nonce-wif-file", nonce.to_str().unwrap(),
            "--blinded-challenge", challenge,
            "--nonce-registry", registry.to_str().unwrap(),
        ]);
        run(&args)
    };
    let c1 = "11".repeat(32);
    let c2 = "22".repeat(32);
    let (ok, _, err) = blind_sign(&nonce_file, &c1, true);
    assert!(ok, "first blind-sign must succeed: {err}");
    for (name, f) in [("copied file", &copied), ("copy in another folder", &copied_elsewhere)] {
        let (ok, _, err) = blind_sign(f, &c2, false);
        assert!(
            !ok && err.contains("already burned"),
            "blind-sign via {name} must be refused: {err}"
        );
    }
    // The negated nonce is the same burn: (n - k)*G has R's x-coordinate.
    let neg_file = fx.dir.join("negated.wif");
    fs::write(&neg_file, format!("{neg_wif}\n")).unwrap();
    let (ok, _, err) = blind_sign(&neg_file, &c2, false);
    assert!(
        !ok && err.contains("already burned"),
        "blind-sign with the negated nonce must be refused: {err}"
    );
    // Registry deleted after use: even a fresh nonce refuses, and the
    // registry is not silently recreated empty.
    let mut kb3 = [0u8; 32];
    kb3[31] = 43;
    let fresh_file = fx.dir.join("fresh-nonce.wif");
    fs::write(
        &fresh_file,
        format!("{}\n", SecretKey::from_bytes(kb3, Network::Regtest).unwrap().to_wif()),
    )
    .unwrap();
    fs::remove_file(&registry).unwrap();
    let (ok, _, err) = blind_sign(&fresh_file, &c1, false);
    assert!(!ok, "blind-sign with a missing registry must refuse: {err}");
    assert!(!err.is_empty(), "missing registry refusal must explain itself");
    assert!(!registry.exists(), "blind-sign must not recreate the registry");
    let _ = fs::remove_dir_all(&fx.dir);
}

// #714 cases 7-8: oracle-attest through an explicit --nonce-registry
// refuses a second outcome presented from a copied nonce file, and a copy
// moved to another folder (whose canonical registry does not exist there)
// fails closed instead of minting a fresh burn registry.
#[test]
fn bypass714_oracle_copied_nonce_and_explicit_registry_refused() {
    let dir = temp_dir("b714-oracle-copy");
    let (ok, kg, err) = run_dlc(&["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {err}");
    let wif = field(&kg, "wif");
    let pubkey = field(&kg, "pubkey");
    let nonce = dir.join("n.nonce");
    let (ok, ann, err) = run_dlc(&[
        "oracle-announce", "--wif", &wif,
        "--nonce-out", nonce.to_str().unwrap(),
        "--event-id", "SR2-714-COPY",
        "--outcomes", "YES,NO", "--maturity-height", "100",
    ]);
    assert!(ok, "announce: {err}");
    let ann_p = dir.join("ann.json");
    fs::write(&ann_p, &ann).unwrap();
    let explicit = dir.join("explicit-nonce.wal");
    let attest = |nonce_f: &PathBuf, outcome: &str, registry: Option<&PathBuf>, create: bool| {
        let mut args = vec!["oracle-attest"];
        if create {
            args.push("--create-nonce-registry");
        }
        if let Some(r) = registry {
            args.extend(["--nonce-registry", r.to_str().unwrap()]);
        }
        args.extend([
            "--wif", &wif,
            "--nonce-file", nonce_f.to_str().unwrap(),
            "--announcement-file", ann_p.to_str().unwrap(),
            "--outcome", outcome,
        ]);
        run_dlc(&args)
    };
    let (ok, _, err) = attest(&nonce, "YES", Some(&explicit), true);
    assert!(ok, "first attest via explicit registry must succeed: {err}");
    // Copied nonce file, second outcome, same explicit registry: refused.
    let copied = dir.join("nonce-backup");
    fs::copy(&nonce, &copied).unwrap();
    let (ok, _, err) = attest(&copied, "NO", Some(&explicit), false);
    assert!(
        !ok && err.contains("already burned"),
        "second outcome from a copied nonce file must be refused: {err}"
    );
    // Copy in another folder without the explicit registry: the canonical
    // registry for that folder is missing, so it refuses and creates none.
    let other_dir = dir.join("elsewhere");
    fs::create_dir_all(&other_dir).unwrap();
    let copied_elsewhere = other_dir.join("n.nonce");
    fs::copy(&nonce, &copied_elsewhere).unwrap();
    let (ok, _, err) = attest(&copied_elsewhere, "NO", None, false);
    assert!(!ok, "attest from a folder copy without its registry must refuse: {err}");
    assert!(
        !other_dir.join(format!("nonce-registry-{pubkey}.wal")).exists(),
        "attest must not mint a fresh canonical registry in the copy's folder"
    );
    let _ = fs::remove_dir_all(&dir);
}
