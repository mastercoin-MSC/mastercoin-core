//! SR-2 (#482, #714): `pq-bind` refuses when its WOTS+ leaf registry has gone
//! missing, and `pq-rotate` spends the new key's leaf in the NEW key's registry.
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
