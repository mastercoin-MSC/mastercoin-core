//! SR-2 (#482, #714): `pq-sign` / `pq-sign-claim` must pin WOTS+ leaves in a
//! persistent registry keyed by `pq_root`, refuse a missing registry instead of
//! recreating it empty, and survive a copied seed file. The `bypass714_*`
//! cases revive the remaining #714 adversarial tests not already on `main`
//! (respelled message hashes, the claim->sign direction, corrupt registry).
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

// #714 bypass: respelling the message hash (uppercase hex, `0x` prefix) must
// not mint a second pin or a second signature for one leaf. The CLI accepts
// only canonical lowercase hex, so a respelling is refused outright; either
// way the original leaf->digest pin must be unchanged afterwards.
#[test]
fn bypass714_respelled_msg_hash_cannot_alias_a_pinned_leaf() {
    let dir = temp_dir("b714-spell");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let _ = pq_root_of(&seed);
    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    assert!(sign(&seed, "0", &a).0, "first pq-sign must succeed");
    let (ok, err) = sign(&seed, "0", &a.to_uppercase());
    assert!(
        !ok && err.contains("invalid --msg-hash"),
        "uppercase respelling must be refused, not normalized into a pin: {err}"
    );
    let (ok, err) = sign(&seed, "0", &format!("0x{b}"));
    assert!(
        !ok && err.contains("invalid --msg-hash"),
        "0x-prefixed different digest must be refused before signing: {err}"
    );
    // The respellings minted nothing: same digest is still the one pin, and a
    // canonically spelled different digest still hits that pin.
    assert!(sign(&seed, "0", &a).0, "original pin must stay idempotent");
    let (ok, err) = sign(&seed, "0", &b);
    assert!(!ok && err.contains("already pinned"), "stderr: {err}");
    let _ = fs::remove_dir_all(&dir);
}

fn claim(seed: &PathBuf, leaf: &str) -> (bool, String) {
    claim_to(seed, leaf, "qs1_emergency_vault_dest_01")
}

fn claim_to(seed: &PathBuf, leaf: &str, dest: &str) -> (bool, String) {
    let (ok, _, err) = run(&[
        "pq-sign-claim",
        "--seed-file",
        seed.to_str().unwrap(),
        "--height",
        "2",
        "--leaf",
        leaf,
        "--network",
        "signet",
        "--sender",
        "mSR2BypassSender1111111111111",
        "--cutoff-height",
        "850000",
        "--destination",
        dest,
    ]);
    (ok, err)
}

// #714 bypass, reverse direction of the case above: a leaf pinned by
// `pq-sign-claim` must refuse a later `pq-sign`, an inline claim seed without
// a registry fails closed, and a bit-flipped registry refuses fresh leaves.
#[test]
fn bypass714_pq_sign_claim_pin_blocks_pq_sign_and_corrupt_registry_refuses() {
    let dir = temp_dir("b714-xcmd");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let root = pq_root_of(&seed);
    let a = "aa".repeat(32);
    let (ok, err) = claim(&seed, "1");
    assert!(ok, "first pq-sign-claim must succeed: {err}");
    let (ok, err) = sign(&seed, "1", &a);
    assert!(
        !ok && err.contains("already pinned"),
        "pq-sign at the leaf pq-sign-claim pinned must be refused: {err}"
    );
    // pq-sign-claim with an inline seed and no registry fails closed too.
    let seed_hex = "42".repeat(32);
    let (ok, _, err) = run(&[
        "pq-sign-claim",
        "--seed-hex",
        &seed_hex,
        "--height",
        "2",
        "--leaf",
        "2",
        "--network",
        "signet",
        "--sender",
        "mSR2BypassSender1111111111111",
        "--cutoff-height",
        "850000",
        "--destination",
        "qs1_emergency_vault_dest_01",
    ]);
    assert!(!ok && err.contains("--leaf-registry"), "stderr: {err}");
    // Corrupt one byte of the shared canonical registry: even a never-used
    // leaf must refuse rather than sign past an unverifiable WAL.
    let registry = dir.join(format!("wots-leaf-registry-{root}.wal"));
    let mut bytes = fs::read(&registry).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&registry, &bytes).unwrap();
    let (ok, err) = sign(&seed, "2", &a);
    assert!(!ok, "corrupt leaf registry must refuse a fresh leaf: {err}");
    assert!(!err.is_empty(), "corrupt registry refusal must explain itself");
    let _ = fs::remove_dir_all(&dir);
}

// #714 case 18: pq-sign-claim to a second destination at one leaf is a
// second digest under a one-time key and must refuse across runs; the
// second destination at a fresh leaf is the control.
#[test]
fn bypass714_pq_sign_claim_refuses_a_second_destination_at_one_leaf() {
    let dir = temp_dir("b714-claim-dest");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let _ = pq_root_of(&seed);
    let (ok, err) = claim_to(&seed, "2", "qs1_emergency_vault_dest_01");
    assert!(ok, "first pq-sign-claim must succeed: {err}");
    let (ok, err) = claim_to(&seed, "2", "qs1_emergency_vault_dest_02");
    assert!(
        !ok && err.contains("already pinned"),
        "second destination at leaf 2 must be refused: {err}"
    );
    let (ok, err) = claim_to(&seed, "3", "qs1_emergency_vault_dest_02");
    assert!(ok, "control: second destination at a fresh leaf must succeed: {err}");
    let _ = fs::remove_dir_all(&dir);
}

// #714 case 17: pq-sign with an inline seed and an explicit registry pins
// across runs, so a second inline-seed sign at the same leaf refuses.
#[test]
fn bypass714_pq_sign_inline_seed_second_message_refused() {
    let dir = temp_dir("b714-sign-inline");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let root = pq_root_of(&seed);
    let registry = dir.join(format!("wots-leaf-registry-{root}.wal"));
    let seed_hex = "42".repeat(32);
    let sign_inline = |mh: &str| {
        let (ok, _, err) = run(&[
            "pq-sign",
            "--seed-hex",
            &seed_hex,
            "--leaf-registry",
            registry.to_str().unwrap(),
            "--height",
            "2",
            "--leaf",
            "1",
            "--msg-hash",
            mh,
        ]);
        (ok, err)
    };
    let (ok, err) = sign_inline(&"aa".repeat(32));
    assert!(ok, "first inline-seed pq-sign must succeed: {err}");
    let (ok, err) = sign_inline(&"bb".repeat(32));
    assert!(
        !ok && err.contains("already pinned"),
        "second inline-seed pq-sign at leaf 1 must be refused: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}
