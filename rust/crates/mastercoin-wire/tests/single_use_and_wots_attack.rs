//! SR-1 attack tests (Rule A): canonical replay keys, the locked `SingleUseStore`, and
//! the #623 WOTS+ one-time leaf pin. Each test shows a concrete replay/aliasing attack
//! being refused. Public API only.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Barrier};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::pq_hash::{verify_hash_merkle_signature, HashMerkleKeypair};
use mastercoin_wire::single_use::{
    parse_txid_hex_lowercase, parse_vout_canonical, CanonicalDepositKey, CanonicalOutpoint,
    NoncePoint33, SingleUseStore, WotsLeafKey, WotsLeafPinSet,
};

fn temp_store_path(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "mcsu1-attack-{}-{}-{}.wal",
        tag,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_file(&p);
    let mut lock = p.clone().into_os_string();
    lock.push(".lock");
    let _ = std::fs::remove_file(PathBuf::from(lock));
    p
}

fn nonce(x_byte: u8) -> NoncePoint33 {
    let mut b = [0u8; 33];
    b[0] = 0x02;
    b[1..].copy_from_slice(&[x_byte; 32]);
    NoncePoint33::from_array(b).unwrap()
}

const TXID_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// --- Attack 1: non-canonical spellings and cross-domain aliasing -------------

#[test]
fn uppercase_hex_and_leading_zero_vout_are_refused_not_normalized() {
    // Uppercase spelling of the same txid must not become a second replay key.
    assert!(parse_txid_hex_lowercase(&TXID_HEX.to_uppercase()).is_err());
    assert!(parse_txid_hex_lowercase(TXID_HEX).is_ok());
    assert!(parse_txid_hex_lowercase(&TXID_HEX[..63]).is_err()); // truncated
    assert!(CanonicalOutpoint::parse_str(&format!("{}:0", TXID_HEX.to_uppercase())).is_err());

    // ":00" / ":01" aliasing of vout 0 / 1, signs, blanks, and overflow all refuse.
    assert!(parse_vout_canonical("00").is_err());
    assert!(parse_vout_canonical("01").is_err());
    assert!(parse_vout_canonical("+1").is_err());
    assert!(parse_vout_canonical("").is_err());
    assert!(parse_vout_canonical(" 1").is_err());
    assert!(parse_vout_canonical("4294967296").is_err()); // u32::MAX + 1
    assert_eq!(parse_vout_canonical("0").unwrap(), 0);
    assert_eq!(parse_vout_canonical("4294967295").unwrap(), u32::MAX);
    assert!(CanonicalOutpoint::parse_str(&format!("{}:00", TXID_HEX)).is_err());
    assert!(CanonicalOutpoint::parse_str(&format!("{}:0:0", TXID_HEX)).is_err());
    assert!(CanonicalOutpoint::parse_str(TXID_HEX).is_err()); // missing vout

    // The one canonical form round-trips byte-for-byte.
    let op = CanonicalOutpoint::parse_str(&format!("{}:7", TXID_HEX)).unwrap();
    assert_eq!(op.to_canonical_string(), format!("{}:7", TXID_HEX));
    assert_eq!(CanonicalOutpoint::from_bytes(&op.to_bytes()).unwrap(), op);
    assert_eq!(op.to_bytes().len(), 36);
    assert!(CanonicalOutpoint::from_bytes(&op.to_bytes()[..35]).is_err());
}

#[test]
fn omni_txid_can_never_alias_a_btc_outpoint() {
    let txid = [0xaa; 32];
    let omni = CanonicalDepositKey::OmniTx(txid);
    let btc = CanonicalDepositKey::BtcOutpoint(CanonicalOutpoint::new(txid, 0));

    // Same 32 txid bytes, different keys: domain tag + length separate them forever.
    assert_ne!(omni, btc);
    assert_eq!(omni.to_bytes().len(), 33);
    assert_eq!(omni.to_bytes()[0], 0x01);
    assert_eq!(btc.to_bytes().len(), 37);
    assert_eq!(btc.to_bytes()[0], 0x02);
    assert_ne!(omni.to_bytes(), btc.to_bytes());

    // Strict decode: no truncated, extended, retagged, or tag-stripped forms.
    assert_eq!(
        CanonicalDepositKey::from_bytes(&omni.to_bytes()).unwrap(),
        omni
    );
    assert_eq!(
        CanonicalDepositKey::from_bytes(&btc.to_bytes()).unwrap(),
        btc
    );
    assert!(CanonicalDepositKey::from_bytes(&txid).is_err()); // bare txid, no tag
    let mut retagged = omni.to_bytes();
    retagged[0] = 0x02;
    assert!(CanonicalDepositKey::from_bytes(&retagged).is_err()); // wrong length for tag
    let mut extended = omni.to_bytes();
    extended.extend_from_slice(&[0, 0, 0, 0]);
    assert!(CanonicalDepositKey::from_bytes(&extended).is_err()); // not a stealth vout=0
    assert!(CanonicalDepositKey::from_bytes(&omni.to_bytes()[..32]).is_err());

    // String constructors go through the same strict parsers.
    assert!(CanonicalDepositKey::omni_tx_from_hex(&TXID_HEX.to_uppercase()).is_err());
    assert!(CanonicalDepositKey::btc_outpoint_from_str(&format!("{}:00", TXID_HEX)).is_err());
}

#[test]
fn nonce_point_rejects_noncanonical_points() {
    let mut bad_prefix = [1u8; 33];
    bad_prefix[0] = 0x04; // uncompressed-point prefix is not a compressed R
    assert!(NoncePoint33::from_array(bad_prefix).is_err());
    let mut zero_x = [0u8; 33];
    zero_x[0] = 0x02;
    assert!(NoncePoint33::from_array(zero_x).is_err()); // identity / zero x
    assert!(NoncePoint33::from_bytes(&[0x02; 32]).is_err()); // truncated
    let ok = nonce(0x11);
    assert_eq!(NoncePoint33::from_bytes(ok.as_bytes()).unwrap(), ok);
}

#[test]
fn wots_pin_set_refuses_second_digest_and_overflow() {
    let root = [0x42; 32];
    let leaf0 = WotsLeafKey::new(root, 0);
    let d1 = sha256(b"digest-1");
    let d2 = sha256(b"digest-2");

    let mut set = WotsLeafPinSet::with_capacity(1);
    assert!(set.pin_or_verify(leaf0, d1).is_ok());
    assert!(set.pin_or_verify(leaf0, d1).is_ok()); // idempotent retry
    assert!(set.pin_or_verify(leaf0, d2).is_err()); // the WOTS-reuse attack
    assert!(set.pin_or_verify(WotsLeafKey::new(root, 1), d2).is_err()); // capacity cap

    // Snapshot round-trips, and tampered snapshots fail closed.
    let snap = set.to_snapshot_bytes();
    let back = WotsLeafPinSet::from_snapshot_bytes(&snap).unwrap();
    assert_eq!(back.get(&leaf0), Some(&d1));
    assert!(WotsLeafPinSet::from_snapshot_bytes(&snap[..snap.len() - 1]).is_err());
    let mut lying_count = snap.clone();
    lying_count[9] = 2; // claims 2 entries, carries 1
    assert!(WotsLeafPinSet::from_snapshot_bytes(&lying_count).is_err());
    assert!(WotsLeafPinSet::from_snapshot_bytes_capped(&snap, 0).is_err()); // count > cap
}

// --- Attack 2: racing handles on one nonce -----------------------------------

#[test]
fn racing_burn_claims_exactly_one_wins() {
    let path = temp_store_path("race");
    SingleUseStore::create(&path).unwrap();
    let target = nonce(0x77);
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let store = SingleUseStore::open(&p).unwrap();
            b.wait();
            store.claim_burn_once(target)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{:?}",
        results
    );
    assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);

    // File intact and still enforcing after the race: replay refuses, fresh nonce works.
    let store = SingleUseStore::open(&path).unwrap();
    assert!(store.claim_burn_once(target).is_err());
    assert!(store.claim_burn_once(nonce(0x78)).is_ok());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn pin_claims_are_idempotent_only_for_the_same_digest() {
    let path = temp_store_path("pin");
    let store = SingleUseStore::create(&path).unwrap();
    let leaf = WotsLeafKey::new([0x42; 32], 3);
    let d1 = sha256(b"pin-1");
    assert!(store.claim_pin_digest(leaf, d1).is_ok());
    assert!(store.claim_pin_digest(leaf, d1).is_ok()); // crash-retry after sync
    assert!(store.claim_pin_digest(leaf, sha256(b"pin-2")).is_err()); // reuse attack
                                                                      // A fresh handle (new process lifetime) still sees the pin.
    let store2 = SingleUseStore::open(&path).unwrap();
    assert!(store2.claim_pin_digest(leaf, sha256(b"pin-2")).is_err());
    assert!(store2
        .claim_pin_digest(WotsLeafKey::new([0x42; 32], 4), d1)
        .is_ok());
    let _ = std::fs::remove_file(&path);
}

// --- Attack 3: corrupt / truncated WAL fails closed --------------------------

#[test]
fn bit_flipped_or_truncated_store_refuses_all_claims() {
    // Bit flip inside a record: tag mismatch must poison the next claim, not be skipped.
    let path = temp_store_path("flip");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x21)).is_ok());
    drop(store);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    assert!(SingleUseStore::open(&path).is_err());
    let _ = std::fs::remove_file(&path);

    // Truncation mid-record (torn write): refuse rather than resurrect the nonce as free.
    let path = temp_store_path("trunc");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x22)).is_ok());
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
    let store = SingleUseStore::open(&path);
    assert!(store.is_err());
    let _ = std::fs::remove_file(&path);

    // Pre-existing empty file is not silently reinitialized over lost state.
    let path = temp_store_path("empty");
    std::fs::write(&path, b"").unwrap();
    assert!(SingleUseStore::open(&path).is_err());
    let _ = std::fs::remove_file(&path);
}

// --- Attack 4: WOTS+ leaf reuse through the signer (#623) --------------------

#[test]
fn signer_refuses_two_digests_at_one_leaf_and_skips_burned_leaves() {
    let seed = sha256(b"sr1-attack-seed");
    let d1 = sha256(b"msg-1");
    let d2 = sha256(b"msg-2");

    let mut kp = HashMerkleKeypair::from_seed(seed, 2).unwrap(); // 4 leaves
    let root = kp.root();
    let sig = kp.sign_at_leaf(0, &d1).unwrap();
    assert!(verify_hash_merkle_signature(&root, &d1, &sig));
    // The one-time-key reuse attack: same leaf, second digest.
    assert!(kp.sign_at_leaf(0, &d2).is_err());
    // Same digest re-signs idempotently and deterministically (crash-retry safe).
    assert_eq!(kp.sign_at_leaf(0, &d1).unwrap().to_bytes(), sig.to_bytes());
    // sign_next must skip leaf 0 (burned for d1), never sign d2 there.
    let next = kp.sign_next(&d2).unwrap();
    assert_eq!(next.leaf_index, 1);
    assert!(verify_hash_merkle_signature(&root, &d2, &next));
    assert_eq!(kp.next_leaf(), 2);
}

#[test]
fn resumed_cursor_floor_refuses_every_below_floor_leaf() {
    let seed = sha256(b"sr1-resume-seed");
    let d = sha256(b"resumed-msg");

    let mut kp = HashMerkleKeypair::from_seed_with_next_leaf(seed, 2, 2).unwrap();
    assert_eq!(kp.next_leaf(), 2);
    assert!(kp.sign_at_leaf(0, &d).is_err()); // consumed before the crash/resume
    assert!(kp.sign_at_leaf(1, &d).is_err());
    let sig = kp.sign_next(&d).unwrap();
    assert_eq!(sig.leaf_index, 2);
    assert_eq!(kp.next_leaf(), 3);

    // A cursor past the tree, or exactly at exhaustion, is handled fail-closed.
    assert!(HashMerkleKeypair::from_seed_with_next_leaf(seed, 2, 5).is_err());
    let mut done = HashMerkleKeypair::from_seed_with_next_leaf(seed, 2, 4).unwrap();
    assert!(done.sign_next(&d).is_err());
    assert!(done.sign_at_leaf(3, &d).is_err()); // below floor, not "last leaf free"
}

#[test]
fn racing_threads_cannot_split_one_leaf_between_two_digests() {
    let kp = Arc::new(HashMerkleKeypair::from_seed(sha256(b"sr1-race-seed"), 2).unwrap());
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for tag in [b"race-a".as_slice(), b"race-b".as_slice()] {
        let kp = Arc::clone(&kp);
        let b = Arc::clone(&barrier);
        let digest = sha256(tag);
        handles.push(std::thread::spawn(move || {
            b.wait();
            kp.sign_at_leaf(0, &digest).map(|s| s.leaf_index)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{:?}",
        results
    );
    assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
}

// --- Alexis cases 1, 2, 3, 7 (PR #703 review) --------------------------------

fn issuer_pk(byte: u8) -> [u8; 33] {
    let mut pk = [byte; 33];
    pk[0] = 0x02;
    pk
}

#[test]
fn alexis1_registry_is_one_per_issuer_key_not_per_nonce_file() {
    // Registry identity/path derive from the issuer pubkey only, so the same issuer
    // signing with a copied nonce file at any path still lands on the one registry.
    let dir = std::env::temp_dir();
    let pk = issuer_pk(0x51);
    let p1 = SingleUseStore::issuer_registry_path(&dir, &pk);
    let p2 = SingleUseStore::issuer_registry_path(&dir, &pk);
    assert_eq!(p1, p2);
    assert_ne!(
        p1,
        SingleUseStore::issuer_registry_path(&dir, &issuer_pk(0x52))
    );

    // A registry bound to issuer A refuses issuer B, and an unbound registry refuses
    // issuer use entirely: a copied nonce cannot be burned into a fresh wrong registry.
    let path = temp_store_path("alexis1");
    let store = SingleUseStore::create_for_issuer(&path, pk).unwrap();
    assert!(store.claim_burn_once(nonce(0x61)).is_ok());
    assert!(SingleUseStore::open_for_issuer(&path, issuer_pk(0x52)).is_err());
    let same = SingleUseStore::open_for_issuer(&path, pk).unwrap();
    assert!(same.claim_burn_once(nonce(0x61)).is_err()); // copied-nonce replay refused
    let _ = std::fs::remove_file(&path);

    let unbound = temp_store_path("alexis1u");
    SingleUseStore::create(&unbound).unwrap();
    assert!(SingleUseStore::open_for_issuer(&unbound, pk).is_err());
    let _ = std::fs::remove_file(&unbound);
}

#[test]
fn alexis2_missing_registry_is_an_error_and_is_never_recreated_empty() {
    // Missing file: open refuses; only explicit create makes a registry.
    let path = temp_store_path("alexis2");
    assert!(SingleUseStore::open(&path).is_err());
    assert!(!path.exists(), "failed open must not create the registry");

    // Deleted after open: the already-open handle must not recreate it empty and
    // resurrect the burned nonce.
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x62)).is_ok());
    std::fs::remove_file(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x62)).is_err());
    assert!(!path.exists(), "claim must not recreate a missing registry");

    // Deleted and replaced with a fresh valid empty store: prefix check refuses.
    let path = temp_store_path("alexis2b");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x63)).is_ok());
    let saved = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    SingleUseStore::create(&path).unwrap(); // attacker's empty replacement
    assert!(store.claim_burn_once(nonce(0x63)).is_err());
    std::fs::write(&path, &saved).unwrap();
    assert!(store.claim_burn_once(nonce(0x63)).is_err()); // still burned in the real file
    let _ = std::fs::remove_file(&path);
}

#[test]
fn alexis3_k_and_n_minus_k_are_one_burn_x_coordinate_only() {
    let mut r = [0u8; 33];
    r[0] = 0x02;
    r[1..].copy_from_slice(&[0x64; 32]);
    let mut neg_r = r;
    neg_r[0] = 0x03; // -R = (n-k)*G: same x, opposite sign
    let a = NoncePoint33::from_array(r).unwrap();
    let b = NoncePoint33::from_array(neg_r).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.x_bytes(), b.x_bytes());

    let path = temp_store_path("alexis3");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(a).is_ok());
    assert!(store.claim_burn_once(b).is_err()); // n-k replay refused, no second signature
    let _ = std::fs::remove_file(&path);
}

#[test]
fn alexis7_stale_lockfile_does_not_block_and_hardlinked_alias_is_refused() {
    // Stale path-named lockfile (the old design's artifact) must be ignored.
    let path = temp_store_path("alexis7");
    let store = SingleUseStore::create(&path).unwrap();
    let mut lock = path.clone().into_os_string();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    std::fs::write(&lock, b"pid=999999 stale").unwrap();
    assert!(store.claim_burn_once(nonce(0x65)).is_ok());
    let _ = std::fs::remove_file(&lock);

    // Gate 1 (#932) supersedes lock-sharing through a hard-link alias with
    // fail-closed refusal (nlink must be exactly 1): no claim can succeed
    // through either name while the alias exists, so the one-burn invariant
    // this case has always asserted still holds, more strictly.
    let alias = temp_store_path("alexis7alias");
    let _ = std::fs::remove_file(&alias);
    if std::fs::hard_link(&path, &alias).is_ok() {
        assert!(SingleUseStore::open(&alias).is_err());
        assert!(store.claim_burn_once(nonce(0x66)).is_err());
        let _ = std::fs::remove_file(&alias);
        assert!(store.claim_burn_once(nonce(0x66)).is_ok());
        assert!(store.claim_burn_once(nonce(0x65)).is_err()); // still burned
    }
    let _ = std::fs::remove_file(&path);
}

// --- Gate 1 (#932): the five SingleUseStore bypasses -------------------------

/// Replace the file at `path` with `bytes` on a *new* inode: the replacement
/// is created as a sibling while the original still exists (so it cannot
/// reuse the original inode), then renamed over the path.
fn replace_with_new_inode(path: &PathBuf, bytes: &[u8]) {
    let sibling = temp_store_path("gate1-sibling");
    std::fs::write(&sibling, bytes).unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::rename(&sibling, path).unwrap();
}

#[test]
fn gate1_bypass1_path_replaced_onto_new_inode_cannot_split_the_lock() {
    // Bypass 1 (flock inode-detachment): the handle pinned inode I1 at
    // create. Swapping the path onto I2 (a byte-identical copy, as an
    // attacker racing the try_lock retry would) must not let this handle
    // lock I2 and approve a burn that a process holding I1 never sees.
    let path = temp_store_path("gate1-b1");
    let store = SingleUseStore::create(&path).unwrap();
    let snapshot = std::fs::read(&path).unwrap();
    replace_with_new_inode(&path, &snapshot);
    assert!(
        store.claim_burn_once(nonce(0x71)).is_err(),
        "claim on a detached/replaced inode must fail closed"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        snapshot,
        "no frame may be appended to the replacement inode"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate1_bypass2_prefix_identical_snapshot_copy_cannot_roll_back_seen() {
    // Bypass 2 (prefix-copy rollback): the swapped-in copy has exactly the
    // (len, prefix_hash) this handle last verified, so the old Seen check
    // passed it. The pinned (dev, ino) must refuse it.
    let path = temp_store_path("gate1-b2");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x72)).is_ok());
    let snapshot = std::fs::read(&path).unwrap();
    replace_with_new_inode(&path, &snapshot);
    assert!(store.claim_burn_once(nonce(0x73)).is_err());
    assert!(store.claim_burn_once(nonce(0x72)).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), snapshot);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate1_bypass3_symlink_hardlink_and_nonregular_store_paths_are_refused() {
    // Bypass 3 (symlink/FIFO/device following): only a regular,
    // singly-linked, non-symlink file may be a store.
    let path = temp_store_path("gate1-b3");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x74)).is_ok());

    // Hard-link alias (nlink == 2) refuses on every platform that can link.
    let alias = temp_store_path("gate1-b3-alias");
    let _ = std::fs::remove_file(&alias);
    if std::fs::hard_link(&path, &alias).is_ok() {
        assert!(SingleUseStore::open(&alias).is_err());
        assert!(store.claim_burn_once(nonce(0x75)).is_err());
        let _ = std::fs::remove_file(&alias);
        assert!(store.claim_burn_once(nonce(0x75)).is_ok());
    }

    // A symlink naming the real store is never followed. Creating one can
    // require privilege on Windows; where creation is refused by the OS
    // the device/directory refusals below still exercise the check, and
    // the symlink assertion runs on Unix and privileged Windows hosts.
    let link = temp_store_path("gate1-b3-link");
    let _ = std::fs::remove_file(&link);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&path, &link).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&path, &link).is_ok();
    #[cfg(not(any(unix, windows)))]
    let linked = false;
    if linked {
        assert!(SingleUseStore::open(&link).is_err());
        let _ = std::fs::remove_file(&link);
    }

    // Non-regular paths: a directory, and /dev/zero on Unix, refuse
    // without being read as a WAL.
    assert!(SingleUseStore::open(std::env::temp_dir()).is_err());
    #[cfg(unix)]
    assert!(SingleUseStore::open("/dev/zero").is_err());
    #[cfg(windows)]
    assert!(SingleUseStore::open("NUL").is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate1_bypass4_create_races_open_without_an_unlocked_unbound_window() {
    // Bypass 4 (unlocked create_inner + missing parent-dir fsync): create
    // now holds the OS lock from before the magic/bind write until after
    // the file and parent-directory syncs, so a process racing create can
    // never observe or append to a half-created, unbound registry. Across
    // repeated races exactly one claim of the raced nonce may succeed and
    // the finished store must be bound to the creator's issuer.
    let pk = issuer_pk(0x76);
    for i in 0..16u8 {
        let path = temp_store_path(&format!("gate1-b4-{}", i));
        let target = nonce(0x80 + i);
        let creator_path = path.clone();
        let creator = std::thread::spawn(move || {
            let store = SingleUseStore::create_for_issuer(&creator_path, pk).unwrap();
            store.claim_burn_once(target).is_ok()
        });
        let mut opener_ok = false;
        for _ in 0..500 {
            match SingleUseStore::open_for_issuer(&path, pk) {
                Ok(store) => {
                    opener_ok = store.claim_burn_once(target).is_ok();
                    break;
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
        let creator_ok = creator.join().unwrap();
        assert_eq!(
            creator_ok as u8 + opener_ok as u8,
            1,
            "iteration {}: exactly one racer may burn the nonce",
            i
        );
        let finished = SingleUseStore::open_for_issuer(&path, pk).unwrap();
        assert!(finished.claim_burn_once(target).is_err());
        assert!(SingleUseStore::open_for_issuer(&path, issuer_pk(0x77)).is_err());
        let _ = std::fs::remove_file(&path);
    }

    // Creating under a parent path that is a regular file (so its
    // "directory" can never be synced) fails closed.
    let not_a_dir = temp_store_path("gate1-b4-notdir");
    std::fs::write(&not_a_dir, b"x").unwrap();
    assert!(SingleUseStore::create(not_a_dir.join("store.wal")).is_err());
    let _ = std::fs::remove_file(&not_a_dir);
}

#[test]
fn gate1_bypass5_middle_frame_excision_is_detected_after_restart() {
    // Bypass 5 (unchained per-frame tags): excising a whole middle frame
    // left every surviving frame's independent tag valid, so the excised
    // burn silently resurrected across a restart. The v2 hash chain must
    // refuse the spliced WAL on the next open.
    let path = temp_store_path("gate1-b5");
    let store = SingleUseStore::create(&path).unwrap();
    for b in [0x81u8, 0x82, 0x83] {
        assert!(store.claim_burn_once(nonce(b)).is_ok());
    }
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    let magic_len = 6usize;
    assert_eq!((bytes.len() - magic_len) % 3, 0);
    let frame_len = (bytes.len() - magic_len) / 3;
    let mut excised = bytes[..magic_len + frame_len].to_vec();
    excised.extend_from_slice(&bytes[magic_len + 2 * frame_len..]);
    std::fs::write(&path, &excised).unwrap();
    assert!(
        SingleUseStore::open(&path).is_err(),
        "a WAL with its middle burn excised must not load"
    );

    // Tail truncation mid-frame likewise refuses, and the restored WAL
    // still enforces every burn.
    std::fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
    assert!(SingleUseStore::open(&path).is_err());
    std::fs::write(&path, &bytes).unwrap();
    let restored = SingleUseStore::open(&path).unwrap();
    assert!(restored.claim_burn_once(nonce(0x82)).is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate1_bypass5_old_unchained_v1_wal_fails_closed() {
    // Format versioning for bypass 5: a v1 (MCSU1) WAL — even a magic-only
    // one the old parser loaded as a valid empty store — is refused, never
    // silently accepted as resurrected empty state.
    let path = temp_store_path("gate1-b5-v1");
    std::fs::write(&path, b"MCSU1\0").unwrap();
    assert!(SingleUseStore::open(&path).is_err());
    let _ = std::fs::remove_file(&path);
}

// --- B-2 / B-3: live-handle fd pin, replacement, symlink, rollback ----------

#[cfg(unix)]
#[test]
fn live_handle_refuses_snapshot_rollback_after_unlink_recreate() {
    // A live signer handle must not accept a pre-burn snapshot written back
    // onto the store path, even if the filesystem reused the inode number.
    let path = temp_store_path("b2-rollback");
    let store = SingleUseStore::create(&path).unwrap();
    let rollback = std::fs::read(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x91)).is_ok());
    assert!(store
        .claim_pin_digest(WotsLeafKey::new([0x42; 32], 7), sha256(b"pin-a"))
        .is_ok());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, &rollback).unwrap();
    assert!(
        store.claim_burn_once(nonce(0x91)).is_err(),
        "ECDSA nonce resurrected by snapshot rollback must stay burned"
    );
    assert!(
        store
            .claim_pin_digest(WotsLeafKey::new([0x42; 32], 7), sha256(b"pin-b"))
            .is_err(),
        "WOTS+ leaf resurrected by snapshot rollback must stay pinned"
    );
    let _ = std::fs::remove_file(&path);
}

#[cfg(unix)]
#[test]
fn live_handle_refuses_symlink_replacement_of_the_store_path() {
    let path = temp_store_path("b2-symlink");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x95)).is_ok());
    let real = temp_store_path("b2-symlink-real");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert!(
        store.claim_burn_once(nonce(0x96)).is_err(),
        "symlink replacement of the store path must fail closed"
    );
    assert!(SingleUseStore::open(&path).is_err());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&real);
}

#[test]
fn restart_after_honest_close_still_refuses_spent_nonce_and_leaf() {
    let path = temp_store_path("b2-restart");
    {
        let store = SingleUseStore::create(&path).unwrap();
        assert!(store.claim_burn_once(nonce(0x97)).is_ok());
        assert!(store
            .claim_pin_digest(WotsLeafKey::new([0x43; 32], 1), sha256(b"restart-a"))
            .is_ok());
    }
    let store = SingleUseStore::open(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x97)).is_err());
    assert!(store
        .claim_pin_digest(WotsLeafKey::new([0x43; 32], 1), sha256(b"restart-b"))
        .is_err());
    let _ = std::fs::remove_file(&path);
}

#[cfg(unix)]
#[test]
fn symlink_store_path_is_refused_on_open() {
    let real = temp_store_path("nofollow-real");
    let link = temp_store_path("nofollow-link");
    SingleUseStore::create(&real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(
        SingleUseStore::open(&link).is_err(),
        "SingleUseStore::open must refuse a symlink path (O_NOFOLLOW)"
    );
    // The real store remains usable.
    let store = SingleUseStore::open(&real).unwrap();
    assert!(store.claim_burn_once(nonce(0x91)).is_ok());
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_file(&real);
}

// --- #714 cases 26-27: cross-process OS-lock hold, clean exit, and kill ----

/// Child-process lock holder, spawned by the two tests below via
/// `current_exe --exact ... --ignored`. Takes the OS lock on the store
/// file, signals readiness, then holds the lock until the release file
/// appears (clean exit) or the parent kills it.
#[test]
#[ignore = "child-process lock holder spawned by the cross-process lock tests"]
fn bypass714_lock_holder_child() {
    let path = std::env::var("MCSU_LOCK_HOLDER_PATH").unwrap();
    let ready = std::env::var("MCSU_LOCK_HOLDER_READY").unwrap();
    let release = std::env::var("MCSU_LOCK_HOLDER_RELEASE").unwrap();
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    f.try_lock().expect("child must take the OS lock");
    std::fs::write(&ready, b"locked").unwrap();
    for _ in 0..12_000 {
        if std::path::Path::new(&release).exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn spawn_lock_holder(path: &PathBuf) -> (std::process::Child, PathBuf, PathBuf) {
    let ready = temp_store_path("lock-ready");
    let release = temp_store_path("lock-release");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bypass714_lock_holder_child",
            "--ignored",
            "--nocapture",
        ])
        .env("MCSU_LOCK_HOLDER_PATH", path)
        .env("MCSU_LOCK_HOLDER_READY", &ready)
        .env("MCSU_LOCK_HOLDER_RELEASE", &release)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn lock-holder child");
    for _ in 0..1_000 {
        if ready.exists() {
            return (child, ready, release);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("lock-holder child never signalled readiness");
}

#[test]
fn bypass714_a_live_process_blocks_claims_until_it_exits() {
    let path = temp_store_path("xproc-exit");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0xa1)).is_ok());
    let leaf = WotsLeafKey::new([0x44; 32], 0);
    // check_pin_digest is the non-mutating pre-check: it accepts a free
    // leaf without appending, and refuses a conflicting digest.
    assert!(store.check_pin_digest(leaf, sha256(b"xproc-a")).is_ok());
    let len_before = std::fs::metadata(&path).unwrap().len();
    assert!(store.check_pin_digest(leaf, sha256(b"xproc-a")).is_ok());
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        len_before,
        "check_pin_digest must not append to the WAL"
    );

    let (mut child, ready, release) = spawn_lock_holder(&path);
    // Capture the blocked results first, then release the child, so a
    // failed assertion cannot strand a lock-holding process.
    let blocked_burn = store.claim_burn_once(nonce(0xa2));
    let blocked_pin = store.claim_pin_digest(leaf, sha256(b"xproc-a"));
    let blocked_open = SingleUseStore::open(&path);
    std::fs::write(&release, b"go").unwrap();
    let status = child.wait().expect("wait for lock-holder child");
    assert!(status.success(), "lock-holder child must exit cleanly");
    assert!(blocked_burn.is_err(), "burn under a live foreign lock must refuse");
    assert!(blocked_pin.is_err(), "pin under a live foreign lock must refuse");
    assert!(blocked_open.is_err(), "open under a live foreign lock must refuse");

    // After the holder exits, prior state is intact and claims work again.
    assert!(store.claim_burn_once(nonce(0xa1)).is_err(), "pre-lock burn stays burned");
    assert!(store.claim_burn_once(nonce(0xa2)).is_ok());
    assert!(store.claim_pin_digest(leaf, sha256(b"xproc-a")).is_ok());
    assert!(store.check_pin_digest(leaf, sha256(b"xproc-b")).is_err());
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_file(&release);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bypass714_a_live_process_blocks_claims_until_it_is_killed() {
    let path = temp_store_path("xproc-kill");
    let store = SingleUseStore::create(&path).unwrap();
    let leaf = WotsLeafKey::new([0x45; 32], 1);
    assert!(store.claim_pin_digest(leaf, sha256(b"kill-a")).is_ok());

    let (mut child, ready, release) = spawn_lock_holder(&path);
    let blocked_burn = store.claim_burn_once(nonce(0xb1));
    let blocked_pin = store.claim_pin_digest(
        WotsLeafKey::new([0x45; 32], 2),
        sha256(b"kill-b"),
    );
    child.kill().expect("kill lock-holder child");
    let _ = child.wait().expect("reap killed lock-holder child");
    assert!(blocked_burn.is_err(), "burn under a live foreign lock must refuse");
    assert!(blocked_pin.is_err(), "pin under a live foreign lock must refuse");

    // The kernel releases the lock on process death; the WAL written
    // before the kill is intact, so the pin survives and new claims work.
    assert!(store.claim_pin_digest(leaf, sha256(b"kill-b")).is_err());
    assert!(store.claim_burn_once(nonce(0xb1)).is_ok());
    assert!(store
        .claim_pin_digest(WotsLeafKey::new([0x45; 32], 2), sha256(b"kill-b"))
        .is_ok());
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_file(&release);
    let _ = std::fs::remove_file(&path);
}
