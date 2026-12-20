//! SR-2b Rule A attack tests for `mastercoin-tx pq-sign` and indexer PQ recovery.
//!
//! 2 (CLI). `pq-sign` at one leaf with a second digest is refused in a fresh
//!    process (crash/restart); the same-digest retry succeeds.
//! 3. `pq_recovery` refuses a recovered single-use state that is a subset of
//!    what was consumed before the crash, and its guarded claim path refuses
//!    a second claim reusing one leaf for a different digest.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use mastercoin_indexer::pq_recovery::PqRecoveryState;
use mastercoin_indexer::{validate_recovered_single_use_store, VotingState};
use mastercoin_wire::hex;
use mastercoin_wire::pq_hash::{
    mcqr_claim_digest_with_network_tag, HashMerkleKeypair, McqrBinding, McqrScheme,
};
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore, WotsLeafKey};
use mastercoin_wire::{Network, OmniPayload};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-tx")
}

fn temp_path(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "mc_sr2b_tx_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn run(args: &[String]) -> (bool, String) {
    let out = Command::new(bin()).args(args).output().expect("spawn tx");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn pq_sign_second_digest_at_same_leaf_refused_across_processes() {
    let seed_file = temp_path("seed");
    std::fs::write(&seed_file, [0x55u8; 32]).unwrap();
    let seed = seed_file.to_string_lossy().into_owned();
    let registry = format!("{}.su", seed);
    let _ = std::fs::remove_file(&registry);

    let base = |msg: String| {
        vec![
            "pq-sign".into(),
            "--seed-file".into(),
            seed.clone(),
            "--height".into(),
            "2".into(),
            "--leaf".into(),
            "1".into(),
            "--msg-hash".into(),
            msg,
        ]
    };
    let (ok, out) = run(&base("aa".repeat(32)));
    assert!(ok, "first pq-sign must succeed: {}", out);
    // Fresh process, same digest: idempotent.
    let (ok, out) = run(&base("aa".repeat(32)));
    assert!(ok, "same-digest pq-sign retry must be idempotent: {}", out);
    // Fresh process, second different digest at the same leaf: refused.
    let (ok, out) = run(&base("bb".repeat(32)));
    assert!(!ok, "second digest at same leaf must be refused: {}", out);
    // Inline seed-hex without a registry must refuse (pin would not persist).
    let (ok, _) = run(&[
        "pq-sign".into(),
        "--seed-hex".into(),
        "55".repeat(32),
        "--leaf".into(),
        "0".into(),
        "--msg-hash".into(),
        "cc".repeat(32),
    ]);
    assert!(!ok, "inline seed-hex without --leaf-registry must be refused");
    let _ = std::fs::remove_file(&seed_file);
    let _ = std::fs::remove_file(&registry);
}

#[test]
fn pq_recovery_refuses_subset_recovery_and_leaf_reuse() {
    // --- subset recovery (resurrection) is refused ---
    let prior_path = temp_path("prior.su");
    let recovered_path = temp_path("recovered.su");
    let leaf = WotsLeafKey::new([0x77; 32], 3);
    let mut nonce_bytes = [0x61u8; 33];
    nonce_bytes[0] = 0x02;
    let nonce = NoncePoint33::from_array(nonce_bytes).unwrap();
    {
        let prior = SingleUseStore::open(&prior_path).unwrap();
        prior.claim_burn_once(nonce).unwrap();
        prior.claim_pin_digest(leaf, [0x88; 32]).unwrap();
    }
    let prior = SingleUseStore::open(&prior_path).unwrap();
    let recovered = SingleUseStore::open(&recovered_path).unwrap();
    assert!(
        validate_recovered_single_use_store(&recovered, &prior).is_err(),
        "recovered subset must be refused (no resurrection of spent leaves)"
    );
    // A recovered store that carries every prior consumption is accepted.
    recovered.claim_burn_once(nonce).unwrap();
    recovered.claim_pin_digest(leaf, [0x88; 32]).unwrap();
    validate_recovered_single_use_store(&recovered, &prior)
        .expect("superset recovery must be accepted");

    // --- guarded recovery claim: same leaf, different claim refused ---
    let kp = HashMerkleKeypair::from_seed([0x51; 32], 3).unwrap();
    let binding =
        McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp.root()).unwrap();
    let mut state = PqRecoveryState::new();
    state.process_anydata(
        &"ab".repeat(32),
        "sender1",
        &OmniPayload::AnyData {
            data: binding.encode_anydata_bytes().unwrap().to_vec(),
        },
        10,
        0,
    );
    let store_path = temp_path("claims.su");
    let store = SingleUseStore::open(&store_path).unwrap();
    let voting = VotingState::new();
    let props: BTreeMap<u32, mastercoin_indexer::PropertyInfo> = BTreeMap::new();

    let claim = |dest: &str| {
        // Fresh keypair instance per claim, as a separate process would have:
        // only the persistent store can stop the leaf reuse below.
        let fresh = HashMerkleKeypair::from_seed([0x51; 32], 3).unwrap();
        let digest =
            mcqr_claim_digest_with_network_tag("regtest", "sender1", 10, dest).unwrap();
        let sig = fresh.sign_at_leaf(1, &digest).unwrap();
        hex::encode(&sig.to_bytes())
    };
    let guarded = |dest: &str, sig: &str| {
        state
            .verify_emergency_claim_guarded(
                &store,
                Network::Regtest,
                100,
                &props,
                &voting,
                "sender1",
                10,
                dest,
                sig,
                None,
            )
            .unwrap()
    };
    let first = guarded("dest-a", &claim("dest-a"));
    assert!(first.valid, "first claim must verify: {:?}", first.reason);
    // Same claim retried: idempotent.
    let retry = guarded("dest-a", &claim("dest-a"));
    assert!(retry.valid, "same claim retry must be idempotent");
    // Same leaf reused for a different destination/claim: refused.
    let reuse = guarded("dest-b", &claim("dest-b"));
    assert!(
        !reuse.valid
            && reuse
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("single_use_leaf_reused"),
        "leaf reuse for a different claim must be refused, got: {:?}",
        reuse.reason
    );

    let _ = std::fs::remove_file(&prior_path);
    let _ = std::fs::remove_file(&recovered_path);
    let _ = std::fs::remove_file(&store_path);
}
