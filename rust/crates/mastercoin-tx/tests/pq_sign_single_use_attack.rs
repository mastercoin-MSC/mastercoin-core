//! SR-2 (#482, #714): `pq-sign` / `pq-sign-claim` must pin WOTS+ leaves in a
//! persistent registry keyed by `pq_root`, refuse a missing registry instead of
//! recreating it empty, and survive a copied seed file.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("mc-sr2tx-{}-{}-{}", name, std::process::id(), ns));
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_mastercoin-tx"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn pq_root_of(seed: &PathBuf) -> String {
    let (ok, out, err) = run(&[
        "pq-keygen",
        "--seed-file",
        seed.to_str().unwrap(),
        "--height",
        "2",
        "--create-leaf-registry",
    ]);
    assert!(ok, "pq-keygen failed: {err}");
    let needle = "\"pq_root\":\"";
    let start = out.find(needle).unwrap() + needle.len();
    out[start..start + 64].to_string()
}

fn sign(seed: &PathBuf, leaf: &str, mh: &str) -> (bool, String) {
    let (ok, _, err) = run(&[
        "pq-sign",
        "--seed-file",
        seed.to_str().unwrap(),
        "--height",
        "2",
        "--leaf",
        leaf,
        "--msg-hash",
        mh,
    ]);
    (ok, err)
}

#[test]
fn pq_sign_second_digest_at_spent_leaf_refused_across_runs() {
    let dir = temp_dir("spent");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let _ = pq_root_of(&seed);
    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    assert!(sign(&seed, "0", &a).0, "first pq-sign must succeed");
    let (ok, err) = sign(&seed, "0", &b);
    assert!(!ok, "second digest at leaf 0 must be refused");
    assert!(err.contains("already pinned"), "stderr: {err}");
    assert!(sign(&seed, "0", &a).0, "same-digest retry is idempotent");
    // pq-sign-claim shares the same canonical registry.
    let (ok, _, err) = run(&[
        "pq-sign-claim",
        "--seed-file",
        seed.to_str().unwrap(),
        "--height",
        "2",
        "--leaf",
        "0",
        "--network",
        "signet",
        "--sender",
        "mSR2BypassSender1111111111111",
        "--cutoff-height",
        "850000",
        "--destination",
        "qs1_emergency_vault_dest_01",
    ]);
    assert!(!ok && err.contains("already pinned"), "claim stderr: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pq_sign_refuses_when_its_registry_has_gone_missing() {
    let dir = temp_dir("missing");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let root = pq_root_of(&seed);
    let registry = dir.join(format!("wots-leaf-registry-{root}.wal"));
    assert!(registry.exists(), "explicit --create-leaf-registry must create the canonical registry");
    let a = "aa".repeat(32);
    assert!(sign(&seed, "0", &a).0);
    fs::remove_file(&registry).unwrap();
    // Even a never-used leaf must refuse: recreating empty would resurrect leaf 0.
    let (ok, err) = sign(&seed, "1", &a);
    assert!(!ok, "missing registry must refuse, stderr: {err}");
    assert!(err.contains("missing"), "stderr: {err}");
    assert!(!registry.exists(), "signing must not silently recreate the registry");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pq_sign_refuses_a_spent_leaf_from_a_copied_seed_file() {
    let dir = temp_dir("copied");
    let seed = dir.join("original.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let _ = pq_root_of(&seed);
    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    assert!(sign(&seed, "0", &a).0);
    // Copy under a different filename in the same directory: the canonical
    // registry is derived from pq_root, so the spent leaf stays spent.
    let copy = dir.join("renamed-copy.seed");
    fs::copy(&seed, &copy).unwrap();
    let (ok, err) = sign(&copy, "0", &b);
    assert!(!ok, "copied seed must not bypass the spent leaf");
    assert!(err.contains("already pinned"), "stderr: {err}");
    assert!(sign(&copy, "0", &a).0, "same digest via copy is idempotent");
    // Inline seed hex without an explicit registry fails closed.
    let seed_hex = "42".repeat(32);
    let (ok, _, err) = run(&[
        "pq-sign",
        "--seed-hex",
        &seed_hex,
        "--height",
        "2",
        "--leaf",
        "1",
        "--msg-hash",
        &a,
    ]);
    assert!(!ok && err.contains("--leaf-registry"), "stderr: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pq_sign_refuses_after_restart_and_symlink_or_file_replacement() {
    let dir = temp_dir("replace");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let root = pq_root_of(&seed);
    let registry = dir.join(format!("wots-leaf-registry-{root}.wal"));
    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    assert!(sign(&seed, "0", &a).0, "first pq-sign must succeed");
    // Restart: a fresh process still sees the pin.
    let (ok, err) = sign(&seed, "0", &b);
    assert!(!ok, "restart must refuse a second digest at leaf 0");
    assert!(err.contains("already pinned"), "stderr: {err}");

    // File replacement with a truncated/unbound WAL must not resurrect the leaf.
    let saved = fs::read(&registry).unwrap();
    fs::remove_file(&registry).unwrap();
    fs::write(&registry, b"MCSU2\0").unwrap();
    let (ok, err) = sign(&seed, "0", &b);
    assert!(!ok, "replaced registry must refuse signing, stderr: {err}");

    // Restoring the honest bytes (new inode) still refuses the spent leaf.
    fs::write(&registry, &saved).unwrap();
    let (ok, err) = sign(&seed, "0", &b);
    assert!(!ok, "restored registry must still refuse leaf 0, stderr: {err}");
    assert!(err.contains("already pinned"), "stderr: {err}");

    // Symlink replacement of the registry path is never followed.
    #[cfg(unix)]
    {
        let real = dir.join("registry.real");
        fs::rename(&registry, &real).unwrap();
        std::os::unix::fs::symlink(&real, &registry).unwrap();
        let (ok, err) = sign(&seed, "1", &a);
        assert!(!ok, "symlink registry must refuse pq-sign, stderr: {err}");
        let _ = fs::remove_file(&registry);
        fs::rename(&real, &registry).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pq_keygen_without_create_flag_does_not_recreate_a_missing_registry() {
    let dir = temp_dir("keygen-recreate");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let root = pq_root_of(&seed);
    let registry = dir.join(format!("wots-leaf-registry-{root}.wal"));
    let a = "aa".repeat(32);
    assert!(sign(&seed, "0", &a).0, "first pq-sign must succeed");
    fs::remove_file(&registry).unwrap();
    let (ok, out, err) = run(&[
        "pq-keygen",
        "--seed-file",
        seed.to_str().unwrap(),
        "--height",
        "2",
    ]);
    assert!(
        ok,
        "pq-keygen without --create-leaf-registry must still print the root: {err}"
    );
    assert!(out.contains(&root), "stdout: {out}");
    assert!(
        !registry.exists(),
        "pq-keygen must not recreate a missing leaf registry"
    );
    let (signed, sign_err) = sign(&seed, "0", &"bb".repeat(32));
    assert!(
        !signed,
        "pq-sign must still refuse after keygen, stderr: {sign_err}"
    );
    assert!(sign_err.contains("missing"), "stderr: {sign_err}");
    let _ = fs::remove_dir_all(&dir);
}
