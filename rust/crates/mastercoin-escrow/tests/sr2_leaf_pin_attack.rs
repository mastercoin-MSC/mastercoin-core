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
    // Same store twice / unbound store: binding check refuses.
    let e = rot(&s1, &s1, pk1, None, &kp1, &kp2, 0, 200).unwrap_err();
    assert!(e.contains("not bound"), "err: {e}");
    assert!(s2.claim_pin_digest(WotsLeafKey::new(kp1.root(), 0), [9u8; 32]).is_err());
    let e = PqIdentityBinding::create_initial_at_leaf_guarded(
        &unbound, &sk1, &kp1, 1, WotRole::Arbiter, 300,
    )
    .unwrap_err();
    assert!(e.contains("not bound"), "err: {e}");
    // Control: the valid rotation at the same leaves still succeeds, proving
    // the refused attempts above pinned nothing to a different digest.
    assert!(rot(&s1, &s2, pk1, None, &kp1, &kp2, 0, 200).is_ok());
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
