//! SR-2b Rule A attack tests: WoT/DLC nonce + WOTS+ leaf single-use via `SingleUseStore`.
//!
//! 1. A second signature reusing a consumed nonce is refused, including after
//!    a simulated crash/restart (drop + reopen the store = new process state).
//! 2. A second, different digest at the same WOTS+ leaf is refused; the
//!    same-digest retry is idempotent, across fresh keypair instances.
//! 4. A reorg/unwind does NOT restore a consumed nonce or leaf: the store is
//!    append-only, so reopening it (the state after any rollback) still refuses.

use std::path::PathBuf;

use mastercoin_escrow::wot::WotRole;
use mastercoin_escrow::wot_pq::PqIdentityBinding;
use mastercoin_escrow::BlindReviewToken;
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::pq_hash::HashMerkleKeypair;
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore, WotsLeafKey};
use mastercoin_wire::Network;

fn temp_store(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "mc_sr2b_{}_{}_{}.su",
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

fn nonce(byte: u8) -> NoncePoint33 {
    let mut b = [byte; 33];
    b[0] = 0x02;
    NoncePoint33::from_array(b).unwrap()
}

#[test]
fn second_signature_reusing_consumed_nonce_refused_after_restart() {
    let path = temp_store("nonce");
    let issuer = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
    let nonce_sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
    let blinded = [0x42; 32];

    {
        let store = SingleUseStore::open(&path).unwrap();
        BlindReviewToken::issue_blind_signature_guarded(&store, &issuer, nonce_sk, &blinded)
            .expect("first blind signature");
        // Same-process second attempt with the same nonce key is refused.
        let nonce_sk2 = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        assert!(
            BlindReviewToken::issue_blind_signature_guarded(&store, &issuer, nonce_sk2, &blinded)
                .is_err(),
            "second signature reusing a consumed nonce must be refused"
        );
    } // drop = simulated crash/restart: all in-memory state gone

    // After restart the burn is still there: refused again, by any handle.
    let store = SingleUseStore::open(&path).unwrap();
    let nonce_sk3 = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
    assert!(
        BlindReviewToken::issue_blind_signature_guarded(&store, &issuer, nonce_sk3, &blinded)
            .is_err(),
        "consumed nonce must stay consumed after crash/restart"
    );
    assert!(store.is_nonce_burned(nonce_from_sk()).unwrap());
    let _ = std::fs::remove_file(&path);
}

fn nonce_from_sk() -> NoncePoint33 {
    let sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
    NoncePoint33::from_array(sk.compressed_pubkey()).unwrap()
}

#[test]
fn second_digest_at_same_wots_leaf_refused_same_digest_idempotent() {
    let path = temp_store("leaf");
    let sk = SecretKey::from_bytes([0x41; 32], Network::Regtest).unwrap();

    {
        let store = SingleUseStore::open(&path).unwrap();
        let kp = HashMerkleKeypair::from_seed([0x51; 32], 3).unwrap();
        PqIdentityBinding::create_initial_at_leaf_guarded(
            &store,
            &sk,
            &kp,
            2,
            WotRole::Arbiter,
            1_700_000_000,
        )
        .expect("first signing at leaf 2");
    } // restart: fresh keypair instance, only the store survives

    let store = SingleUseStore::open(&path).unwrap();
    let kp = HashMerkleKeypair::from_seed([0x51; 32], 3).unwrap();
    // Same digest (same bound_at) retry is idempotent.
    PqIdentityBinding::create_initial_at_leaf_guarded(
        &store,
        &sk,
        &kp,
        2,
        WotRole::Arbiter,
        1_700_000_000,
    )
    .expect("same-digest retry must be idempotent");
    // A second, different digest (different bound_at) at the same leaf is refused.
    let kp2 = HashMerkleKeypair::from_seed([0x51; 32], 3).unwrap();
    assert!(
        PqIdentityBinding::create_initial_at_leaf_guarded(
            &store,
            &sk,
            &kp2,
            2,
            WotRole::Arbiter,
            1_700_000_999,
        )
        .is_err(),
        "second digest at the same WOTS+ leaf must be refused"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn reorg_unwind_does_not_restore_consumed_nonce_or_leaf() {
    let path = temp_store("reorg");
    let leaf = WotsLeafKey::new([0x77; 32], 5);
    {
        let store = SingleUseStore::open(&path).unwrap();
        store.claim_burn_once(nonce(0x61)).unwrap();
        store.claim_pin_digest(leaf, [0x88; 32]).unwrap();
    }
    // Simulate a reorg: chain state rolls back, then the store is reopened.
    // SingleUseStore has no unwind, so both consumptions survive the rollback.
    let store = SingleUseStore::open(&path).unwrap();
    assert!(store.is_nonce_burned(nonce(0x61)).unwrap());
    assert_eq!(store.pinned_digest(leaf).unwrap(), Some([0x88; 32]));
    assert!(
        store.claim_burn_once(nonce(0x61)).is_err(),
        "reorg must not restore a consumed nonce"
    );
    assert!(
        store.claim_pin_digest(leaf, [0x99; 32]).is_err(),
        "reorg must not let a consumed leaf sign a new digest"
    );
    // Same-digest re-pin stays idempotent after the reorg.
    store.claim_pin_digest(leaf, [0x88; 32]).unwrap();
    let _ = std::fs::remove_file(&path);
}
