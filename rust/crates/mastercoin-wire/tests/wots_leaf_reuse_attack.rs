//! Attack tests for the remaining signer-side WOTS+ leaf-reuse paths (#271).
//!
//! PR #482 / #519 (branch-only) pin `(owner_pq_root, leaf_index)` at the shielded-v3
//! settlement registry across rollback/reorg. They do not touch the signer. Before this
//! change, `HashMerkleKeypair::sign_at_leaf(&self, ..)` kept no record of signed leaves, so
//! one instance could sign two different digests at the same one-time leaf — sequentially,
//! by mixing `sign_next` with `sign_at_leaf`, or concurrently through a shared `Arc` — and
//! `from_seed` always restarted at leaf 0 with no way to resume a persisted cursor after a
//! crash. Each test below drives one of those attacks through the public API and shows it
//! refused (or, for the honest paths, still working).
//!
//! Mutation check (SECURITY-CHECKLIST item 12): deleting the `reserve_leaf` insert/check in
//! `pq_hash.rs` makes `second_digest_at_same_leaf_is_refused`,
//! `sign_next_never_reuses_a_leaf_taken_by_sign_at_leaf`, and
//! `concurrent_signers_cannot_sign_two_digests_at_one_leaf` fail;
//! deleting the `signing_floor` check makes the restart/resume tests fail.

use std::sync::Arc;

use mastercoin_wire::hash::sha256;
use mastercoin_wire::pq_hash::{
    verify_hash_merkle_signature, HashMerkleKeypair, ZeroizingSeed,
};

fn seed(byte: u8) -> ZeroizingSeed {
    ZeroizingSeed::from_mut_array(&mut [byte; 32]).unwrap()
}

fn keypair(byte: u8, height: u8) -> HashMerkleKeypair {
    HashMerkleKeypair::from_zeroizing_seed(&seed(byte), height).unwrap()
}

#[test]
fn second_digest_at_same_leaf_is_refused() {
    let kp = keypair(0xA1, 3);
    let root = kp.root();
    let first = sha256(b"leaf-reuse-attack:first");
    let second = sha256(b"leaf-reuse-attack:second");

    let sig = kp.sign_at_leaf(2, &first).unwrap();
    assert!(verify_hash_merkle_signature(&root, &first, &sig));

    // The attack: same one-time leaf, different digest. Pre-fix this returned a second
    // valid signature, exposing both Winternitz chain positions for leaf 2.
    let err = kp.sign_at_leaf(2, &second).unwrap_err();
    assert!(
        err.to_string().contains("refusing WOTS+ one-time leaf reuse"),
        "unexpected error: {err}"
    );
    assert!(kp.is_leaf_used(2));
    assert_eq!(kp.used_leaf_indices(), vec![2]);
    assert_eq!(kp.remaining_signatures(), 7);

    // Re-signing the SAME digest at the same leaf is deterministic and reveals nothing
    // new (identical-bundle resubmission after a crash), so it must still succeed and
    // reproduce the identical signature — never a different one.
    let again = kp.sign_at_leaf(2, &first).unwrap();
    assert_eq!(again.to_bytes(), sig.to_bytes());
    assert!(verify_hash_merkle_signature(&root, &first, &again));

    // Other leaves are unaffected.
    let other = kp.sign_at_leaf(3, &second).unwrap();
    assert!(verify_hash_merkle_signature(&root, &second, &other));
}

#[test]
fn sign_next_never_reuses_a_leaf_taken_by_sign_at_leaf() {
    let mut kp = keypair(0xA2, 2); // 4 leaves
    let root = kp.root();
    let msg_a = sha256(b"mixed-api:a");
    let msg_b = sha256(b"mixed-api:b");
    let msg_c = sha256(b"mixed-api:c");

    // Take leaf 0 through the explicit-leaf API, then attack via the cursor API: pre-fix
    // `sign_next` handed out leaf 0 again because it only tracked its own cursor.
    let explicit = kp.sign_at_leaf(0, &msg_a).unwrap();
    assert!(verify_hash_merkle_signature(&root, &msg_a, &explicit));

    let next = kp.sign_next(&msg_b).unwrap();
    assert_eq!(next.leaf_index, 1, "sign_next must skip the reserved leaf 0");
    assert!(verify_hash_merkle_signature(&root, &msg_b, &next));

    // And the reverse mix: a leaf handed out by `sign_next` cannot be re-signed through
    // `sign_at_leaf` with a different digest.
    assert!(kp.sign_at_leaf(1, &msg_c).is_err());

    // Exhaustion still fails closed once every leaf is reserved by either API.
    kp.sign_next(&msg_c).unwrap(); // leaf 2
    kp.sign_at_leaf(3, &msg_c).unwrap();
    assert_eq!(kp.remaining_signatures(), 0);
    assert!(kp.sign_next(&msg_c).is_err());
}

#[test]
fn concurrent_signers_cannot_sign_two_digests_at_one_leaf() {
    let kp = Arc::new(keypair(0xA3, 3));
    let root = kp.root();
    let digest_a = sha256(b"concurrent:a");
    let digest_b = sha256(b"concurrent:b");

    // Two threads race the same leaf with different digests through `&self`/`Arc`.
    // Exactly one may win; the loser must be refused, never produce a second signature.
    let kp_a = Arc::clone(&kp);
    let thread_a = std::thread::spawn(move || kp_a.sign_at_leaf(5, &digest_a));
    let result_b = kp.sign_at_leaf(5, &digest_b);
    let result_a = thread_a.join().unwrap();

    let (ok_count, winning_digest) = match (&result_a, &result_b) {
        (Ok(sig), Err(_)) => {
            assert!(verify_hash_merkle_signature(&root, &digest_a, sig));
            (1, digest_a)
        }
        (Err(_), Ok(sig)) => {
            assert!(verify_hash_merkle_signature(&root, &digest_b, sig));
            (1, digest_b)
        }
        (Ok(_), Ok(_)) => panic!("both concurrent signers signed leaf 5: one-time leaf reused"),
        (Err(e1), Err(e2)) => panic!("both concurrent signers refused: {e1} / {e2}"),
    };
    assert_eq!(ok_count, 1);

    // The losing digest stays refused after the race; the winning digest re-derives
    // the identical deterministic signature.
    let loser = if winning_digest == digest_a {
        digest_b
    } else {
        digest_a
    };
    assert!(kp.sign_at_leaf(5, &loser).is_err());
    assert!(kp.sign_at_leaf(5, &winning_digest).is_ok());
}

#[test]
fn restart_with_persisted_cursor_burns_old_leaves() {
    let msg_a = sha256(b"restart:a");
    let msg_b = sha256(b"restart:b");
    let msg_c = sha256(b"restart:c");

    // Session 1: sign two digests, persist the cursor the way a wallet must
    // (durably, before publishing the signatures).
    let (root, persisted_next) = {
        let mut kp = keypair(0xA4, 3);
        let root = kp.root();
        let s1 = kp.sign_next(&msg_a).unwrap();
        let s2 = kp.sign_next(&msg_b).unwrap();
        assert_eq!((s1.leaf_index, s2.leaf_index), (0, 1));
        assert!(verify_hash_merkle_signature(&root, &msg_a, &s1));
        assert!(verify_hash_merkle_signature(&root, &msg_b, &s2));
        (root, kp.next_leaf())
        // `kp` dropped here: process crash / restart boundary.
    };
    assert_eq!(persisted_next, 2);

    // Session 2, resumed from the persisted cursor: the old leaves refuse EVERY digest
    // (their original digests are gone), and signing continues at leaf 2.
    let mut resumed =
        HashMerkleKeypair::from_zeroizing_seed_with_next_leaf(&seed(0xA4), 3, persisted_next)
            .unwrap();
    assert_eq!(resumed.root(), root);
    assert_eq!(resumed.signing_floor(), 2);
    assert_eq!(resumed.used_leaf_indices(), vec![0, 1]);
    assert!(resumed.sign_at_leaf(0, &msg_c).is_err());
    assert!(resumed.sign_at_leaf(1, &msg_b).is_err(), "even the original digest");
    let s3 = resumed.sign_next(&msg_c).unwrap();
    assert_eq!(s3.leaf_index, 2);
    assert!(verify_hash_merkle_signature(&root, &msg_c, &s3));
    assert_eq!(resumed.next_leaf(), 3);
}

#[test]
fn resumed_cursor_bounds_are_fail_closed() {
    // next_leaf == capacity is a legitimately exhausted tree, not an error to construct,
    // but it must refuse every further signature.
    let mut exhausted =
        HashMerkleKeypair::from_zeroizing_seed_with_next_leaf(&seed(0xA5), 2, 4).unwrap();
    assert_eq!(exhausted.remaining_signatures(), 0);
    assert!(exhausted.sign_next(&sha256(b"exhausted")).is_err());
    assert!(exhausted.sign_at_leaf(3, &sha256(b"exhausted")).is_err());

    // A persisted cursor beyond the tree is corrupt state: refuse to construct, never
    // wrap back around to leaf 0.
    assert!(
        HashMerkleKeypair::from_zeroizing_seed_with_next_leaf(&seed(0xA5), 2, 5).is_err()
    );
    assert!(HashMerkleKeypair::from_seed_with_next_leaf([0xA5; 32], 2, u32::MAX).is_err());
}

#[test]
fn fresh_instance_is_a_new_tree_not_a_resume() {
    // Pins the documented contract: plain `from_seed` starts at leaf 0. Callers who
    // signed before MUST resume via `from_seed_with_next_leaf`; the type cannot tell a
    // brand-new tree from a forgotten cursor, which is why verifier-side
    // `(root, leaf_index)` pinning (settlement registry / WoT overlay) remains required.
    let kp = keypair(0xA6, 2);
    assert_eq!(kp.next_leaf(), 0);
    assert_eq!(kp.signing_floor(), 0);
    assert!(kp.used_leaf_indices().is_empty());
}
