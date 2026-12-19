//! `MCPQ1` reserve-ahead stateful keystore for `HashMerkle` (scheme `0x01`)
//! signing keys (SP 800-208 state discipline; `HASH-ONLY-CRYPTO-RESILIENCE.md`
//! section 3, job 20261214-2139 step 3).
//!
//! A one-time `WOTS+` leaf must never sign twice. This module persists the
//! leaf counter on disk and enforces reserve-ahead semantics: [`Mcpq1Keystore::reserve`]
//! increments `next_leaf`, writes the updated record to a temporary file,
//! fsyncs it, atomically renames it over the keystore file, and fsyncs the
//! parent directory — strictly BEFORE the caller computes or outputs any
//! signature. A crash after reservation wastes the leaf; it never reuses it.
//!
//! Reservation is also exclusively locked across processes: `reserve`
//! takes an OS file lock on `<path>.lock` (released by the kernel if the
//! holder dies, so no stale-lock recovery is ever needed), re-reads the
//! on-disk counter under the lock, and fails closed if the counter moved
//! backwards or the keystore identity changed. Two processes sharing one
//! keystore file therefore can never observe the same `next_leaf`.
//!
//! On-disk record (fixed 128 bytes):
//! `magic "MCPQ1" (5) || version u8 (1) || creation_uuid (16) ||
//!  purpose_domain u8 || height u8 || next_leaf u32 BE ||
//!  seed (32) || reserved (34 zero bytes) || hmac_tag (32)`
//! where `hmac_tag = HMAC-SHA256(seed, "Mastercoin:MCPQ1:Tag:v1" ||
//! all preceding record bytes)`. Any tamper or truncation fails closed.
//!
//! `std`-only, zero external crates, consistent with the rest of
//! `mastercoin-wire`. The seed never leaves this module except through the
//! crate-internal accessor used by the signing path.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::error::WireError;
use crate::hash::hmac_sha256;
use crate::pq_hash::{
    ct_eq_32, verify_hash_merkle_signature, zeroize_bytes, HashMerkleKeypair, HashMerkleSignature,
    MAX_HASH_MERKLE_HEIGHT, MIN_HASH_MERKLE_HEIGHT,
};

/// 5-byte protocol magic `"MCPQ1"`.
pub const MCPQ1_MAGIC: [u8; 5] = *b"MCPQ1";
/// Record format version (`0x01`).
pub const MCPQ1_VERSION: u8 = 1;
/// Exact serialized record length in bytes.
pub const MCPQ1_RECORD_LEN: usize = 128;

const DOMAIN_MCPQ1_TAG: &[u8] = b"Mastercoin:MCPQ1:Tag:v1";

/// Mandatory 1-byte purpose domain embedded in a keystore (job step 4:
/// domain separation). The same seed under two purposes is two unrelated
/// keystores; the Merkle pubseed/root are derived per purpose inside
/// `HashMerkleKeypair::from_seed_with_purpose`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum McpqPurpose {
    /// L1 MCQR emergency recovery signing.
    McqrL1Recovery = 0x01,
    /// Web-of-trust attestation signing.
    WotAttestation = 0x02,
    /// Web-of-trust bond delegation signing.
    WotBondDelegation = 0x03,
}

impl McpqPurpose {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::McqrL1Recovery),
            0x02 => Ok(Self::WotAttestation),
            0x03 => Ok(Self::WotBondDelegation),
            other => Err(WireError::InvalidPayload(format!(
                "unknown MCPQ1 purpose domain 0x{:02x}",
                other
            ))),
        }
    }
}

/// Outcome of a successful leaf reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedLeaf {
    /// The leaf index the caller may now sign with (exactly once).
    pub leaf: u32,
    /// `true` once at least 75% of the tree's leaves are consumed.
    pub depletion_warning: bool,
}

/// A loaded `MCPQ1` keystore bound to its on-disk path.
pub struct Mcpq1Keystore {
    path: PathBuf,
    creation_uuid: [u8; 16],
    purpose: McpqPurpose,
    height: u8,
    next_leaf: u32,
    seed: [u8; 32],
}

impl Drop for Mcpq1Keystore {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl Mcpq1Keystore {
    /// Total number of leaves in this keystore's tree (`2^height`).
    pub fn total_leaves(&self) -> u32 {
        1u32 << self.height
    }

    pub fn purpose(&self) -> McpqPurpose {
        self.purpose
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn creation_uuid(&self) -> [u8; 16] {
        self.creation_uuid
    }

    /// The next unreserved leaf index (leaves below this are spent or wasted).
    pub fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Crate-internal access to the seed for the signing path.
    pub(crate) fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    fn validate_fields(
        creation_uuid: &[u8; 16],
        height: u8,
        seed: &[u8; 32],
    ) -> Result<(), WireError> {
        if ct_eq_32(seed, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "MCPQ1 seed must not be all-zero".into(),
            ));
        }
        if creation_uuid.iter().all(|b| *b == 0) {
            return Err(WireError::InvalidPayload(
                "MCPQ1 creation_uuid must not be all-zero".into(),
            ));
        }
        if !(MIN_HASH_MERKLE_HEIGHT..=MAX_HASH_MERKLE_HEIGHT).contains(&height) {
            return Err(WireError::InvalidPayload(format!(
                "MCPQ1 height {} outside {}..={}",
                height, MIN_HASH_MERKLE_HEIGHT, MAX_HASH_MERKLE_HEIGHT
            )));
        }
        Ok(())
    }

    fn serialize(&self) -> [u8; MCPQ1_RECORD_LEN] {
        let mut out = [0u8; MCPQ1_RECORD_LEN];
        out[0..5].copy_from_slice(&MCPQ1_MAGIC);
        out[5] = MCPQ1_VERSION;
        out[6..22].copy_from_slice(&self.creation_uuid);
        out[22] = self.purpose as u8;
        out[23] = self.height;
        out[24..28].copy_from_slice(&self.next_leaf.to_be_bytes());
        out[28..60].copy_from_slice(&self.seed);
        // out[60..96] reserved zero bytes.
        let mut mac_input = Vec::with_capacity(DOMAIN_MCPQ1_TAG.len() + 96);
        mac_input.extend_from_slice(DOMAIN_MCPQ1_TAG);
        mac_input.extend_from_slice(&out[0..96]);
        let tag = hmac_sha256(&self.seed, &mac_input);
        out[96..128].copy_from_slice(&tag);
        out
    }

    fn parse(path: &Path, bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != MCPQ1_RECORD_LEN {
            return Err(WireError::InvalidPayload(format!(
                "MCPQ1 record must be {} bytes, got {}",
                MCPQ1_RECORD_LEN,
                bytes.len()
            )));
        }
        if bytes[0..5] != MCPQ1_MAGIC {
            return Err(WireError::InvalidPayload("bad MCPQ1 magic".into()));
        }
        if bytes[5] != MCPQ1_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported MCPQ1 version {}",
                bytes[5]
            )));
        }
        let mut creation_uuid = [0u8; 16];
        creation_uuid.copy_from_slice(&bytes[6..22]);
        let purpose = McpqPurpose::from_u8(bytes[22])?;
        let height = bytes[23];
        let next_leaf = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[28..60]);
        if bytes[60..96].iter().any(|b| *b != 0) {
            zeroize_bytes(&mut seed);
            return Err(WireError::InvalidPayload(
                "MCPQ1 reserved bytes must be zero".into(),
            ));
        }
        let mut mac_input = Vec::with_capacity(DOMAIN_MCPQ1_TAG.len() + 96);
        mac_input.extend_from_slice(DOMAIN_MCPQ1_TAG);
        mac_input.extend_from_slice(&bytes[0..96]);
        let expected = hmac_sha256(&seed, &mac_input);
        let mut stored = [0u8; 32];
        stored.copy_from_slice(&bytes[96..128]);
        if !ct_eq_32(&expected, &stored) {
            zeroize_bytes(&mut seed);
            return Err(WireError::InvalidPayload(
                "MCPQ1 HMAC tag mismatch (tampered or wrong keystore)".into(),
            ));
        }
        Self::validate_fields(&creation_uuid, height, &seed)?;
        if next_leaf > (1u32 << height) {
            zeroize_bytes(&mut seed);
            return Err(WireError::InvalidPayload(
                "MCPQ1 next_leaf beyond tree size".into(),
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            creation_uuid,
            purpose,
            height,
            next_leaf,
            seed,
        })
    }

    /// Atomically persist the current record: write `<path>.tmp`, fsync the
    /// file, rename over `<path>`, fsync the parent directory.
    fn persist(&self) -> Result<(), WireError> {
        let record = self.serialize();
        let mut tmp_os = self.path.clone().into_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 tmp open: {}", e)))?;
            f.write_all(&record)
                .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 tmp write: {}", e)))?;
            f.sync_all()
                .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 tmp fsync: {}", e)))?;
        }
        std::fs::rename(&tmp_path, &self.path)
            .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 rename: {}", e)))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let dir = File::open(parent)
                    .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 dir open: {}", e)))?;
                dir.sync_all()
                    .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 dir fsync: {}", e)))?;
            }
        }
        Ok(())
    }

    /// Create a fresh keystore at `path` (fails if the file already exists)
    /// with `next_leaf = 0`, persisted atomically before returning.
    pub fn create(
        path: &Path,
        creation_uuid: [u8; 16],
        purpose: McpqPurpose,
        height: u8,
        seed: [u8; 32],
    ) -> Result<Self, WireError> {
        Self::validate_fields(&creation_uuid, height, &seed)?;
        // Serialize concurrent creators on the same path; the existence
        // check and the initial persist happen under the lock.
        let _lock = Self::acquire_exclusive_lock(path)?;
        if path.exists() {
            return Err(WireError::InvalidPayload(
                "MCPQ1 keystore already exists; refusing to overwrite".into(),
            ));
        }
        let ks = Self {
            path: path.to_path_buf(),
            creation_uuid,
            purpose,
            height,
            next_leaf: 0,
            seed,
        };
        ks.persist()?;
        Ok(ks)
    }

    /// Load and authenticate an existing keystore. Fails closed on any
    /// truncation, tamper, or HMAC mismatch.
    pub fn load(path: &Path) -> Result<Self, WireError> {
        let mut f = File::open(path)
            .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 open: {}", e)))?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)
            .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 read: {}", e)))?;
        Self::parse(path, &bytes)
    }

    /// The 32-byte Merkle root of this keystore's tree (the public key
    /// committed on-chain for scheme 0x01). Recomputed from the seed
    /// inside this crate; the seed itself never leaves the crate.
    pub fn root(&self) -> Result<[u8; 32], WireError> {
        Ok(HashMerkleKeypair::from_seed_with_purpose(self.seed, self.height, self.purpose as u8)?.root())
    }

    /// Reserve-ahead signing: reserve the next leaf FIRST (the incremented
    /// counter is durably persisted by [`Mcpq1Keystore::reserve`] before any
    /// signature is computed), then sign `msg_hash` at exactly that leaf.
    /// A crash between the two steps wastes the leaf; it can never be
    /// reused, because the persisted counter has already moved past it.
    /// Returns the reservation, the tree root, and the signature.
    pub fn reserve_and_sign(
        &mut self,
        msg_hash: &[u8; 32],
    ) -> Result<(ReservedLeaf, [u8; 32], HashMerkleSignature), WireError> {
        let reserved = self.reserve()?;
        let kp = HashMerkleKeypair::from_seed_with_purpose(self.seed, self.height, self.purpose as u8)?;
        let root = kp.root();
        let sig = kp.sign_at_leaf(reserved.leaf, msg_hash)?;
        if !verify_hash_merkle_signature(&root, msg_hash, &sig) {
            return Err(WireError::InvalidPayload(
                "MCPQ1 reserve_and_sign self-verify failed".into(),
            ));
        }
        Ok((reserved, root, sig))
    }

    /// Reserve-ahead keypair access for callers whose message digest is
    /// computed inside a library constructor (e.g. the WoT artifact
    /// constructors in `mastercoin-escrow`, which sign at an explicit leaf).
    /// The leaf is reserved FIRST (persisted by [`Mcpq1Keystore::reserve`]
    /// before this returns), then the keypair for this keystore's tree is
    /// built in-process; the caller must sign at exactly `reserved.leaf`
    /// and no other. A crash after reservation wastes the leaf; it is never
    /// reused. The seed itself is never exposed.
    pub fn reserve_and_keypair(
        &mut self,
    ) -> Result<(ReservedLeaf, HashMerkleKeypair), WireError> {
        let reserved = self.reserve()?;
        let kp = HashMerkleKeypair::from_seed_with_purpose(self.seed, self.height, self.purpose as u8)?;
        Ok((reserved, kp))
    }

    /// Take the exclusive cross-process lock for this keystore
    /// (`<path>.lock`). The returned `File` is the lock guard: the OS
    /// releases the lock when it is dropped (including on process
    /// death). Fails closed if another process holds the lock.
    fn acquire_exclusive_lock(path: &Path) -> Result<File, WireError> {
        let mut lock_os = path.to_path_buf().into_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let lock_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| WireError::InvalidPayload(format!("MCPQ1 lock open: {}", e)))?;
        lock_file.try_lock().map_err(|e| {
            WireError::InvalidPayload(format!(
                "MCPQ1 keystore is locked by another process ({}); refusing to reserve a leaf without exclusive state access",
                e
            ))
        })?;
        Ok(lock_file)
    }

    /// Re-read the persisted record and adopt its counter, verifying the
    /// on-disk keystore is still this keystore. Caller must hold the
    /// exclusive lock. Fails closed on identity change or a counter
    /// that moved backwards (e.g. a restored backup).
    fn resync_from_disk(&mut self) -> Result<(), WireError> {
        let on_disk = Self::load(&self.path)?;
        if on_disk.creation_uuid != self.creation_uuid
            || on_disk.purpose != self.purpose
            || on_disk.height != self.height
            || !ct_eq_32(&on_disk.seed, &self.seed)
        {
            return Err(WireError::InvalidPayload(
                "MCPQ1 keystore on disk no longer matches the loaded keystore identity; refusing to reserve".into(),
            ));
        }
        if on_disk.next_leaf < self.next_leaf {
            return Err(WireError::InvalidPayload(format!(
                "MCPQ1 next_leaf moved backwards on disk ({} < {}); refusing to reserve (possible restored backup)",
                on_disk.next_leaf, self.next_leaf
            )));
        }
        self.next_leaf = on_disk.next_leaf;
        Ok(())
    }

    /// Reserve the next leaf. Under the exclusive lock the on-disk
    /// counter is re-read, then the incremented counter is durably
    /// persisted (tmp + fsync + rename + dir fsync) BEFORE this
    /// returns, so a crash after reservation wastes the leaf instead
    /// of ever reusing it — and a concurrent process can never be
    /// handed the same leaf. Hard-locks once the tree is exhausted
    /// (`next_leaf == 2^height`).
    pub fn reserve(&mut self) -> Result<ReservedLeaf, WireError> {
        let _lock = Self::acquire_exclusive_lock(&self.path)?;
        self.resync_from_disk()?;
        let total = self.total_leaves();
        if self.next_leaf >= total {
            return Err(WireError::InvalidPayload(format!(
                "MCPQ1 keystore exhausted: all {} leaves consumed (hard lock)",
                total
            )));
        }
        let leaf = self.next_leaf;
        self.next_leaf += 1;
        if let Err(e) = self.persist() {
            // Persistence failed: the in-memory counter stays advanced
            // (fail-closed — never hand the same leaf out twice from this
            // process); the caller must reload from disk before retrying.
            return Err(e);
        }
        let depletion_warning = self.next_leaf * 4 >= total * 3;
        Ok(ReservedLeaf {
            leaf,
            depletion_warning,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering as AOrd};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, AOrd::SeqCst);
        std::env::temp_dir().join(format!(
            "mcpq1-test-{}-{}-{}.bin",
            std::process::id(),
            tag,
            n
        ))
    }

    fn uuid() -> [u8; 16] {
        let mut u = [0u8; 16];
        u[0] = 0x4d;
        u[15] = 0x01;
        u
    }

    fn seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        s
    }

    #[test]
    fn create_load_roundtrip() {
        let path = temp_path("roundtrip");
        let ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotAttestation, 4, seed())
            .unwrap();
        assert_eq!(ks.next_leaf(), 0);
        assert_eq!(ks.total_leaves(), 16);
        drop(ks);
        let loaded = Mcpq1Keystore::load(&path).unwrap();
        assert_eq!(loaded.purpose(), McpqPurpose::WotAttestation);
        assert_eq!(loaded.height(), 4);
        assert_eq!(loaded.next_leaf(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn create_refuses_overwrite_and_bad_fields() {
        let path = temp_path("overwrite");
        let _ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::McqrL1Recovery, 2, seed())
            .unwrap();
        assert!(Mcpq1Keystore::create(&path, uuid(), McpqPurpose::McqrL1Recovery, 2, seed())
            .is_err());
        let _ = std::fs::remove_file(&path);
        let path2 = temp_path("badseed");
        assert!(Mcpq1Keystore::create(
            &path2,
            uuid(),
            McpqPurpose::McqrL1Recovery,
            2,
            [0u8; 32]
        )
        .is_err());
        let path3 = temp_path("badheight");
        assert!(Mcpq1Keystore::create(&path3, uuid(), McpqPurpose::McqrL1Recovery, 0, seed())
            .is_err());
        assert!(Mcpq1Keystore::create(&path3, uuid(), McpqPurpose::McqrL1Recovery, 11, seed())
            .is_err());
    }

    #[test]
    fn reserve_never_reuses_and_survives_reload() {
        let path = temp_path("reserve");
        let mut ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotBondDelegation, 3, seed())
            .unwrap();
        let r0 = ks.reserve().unwrap();
        let r1 = ks.reserve().unwrap();
        assert_eq!(r0.leaf, 0);
        assert_eq!(r1.leaf, 1);
        assert!(!r0.depletion_warning);
        drop(ks);
        // Simulated crash between reserve and sign: leaf 1 was reserved and
        // persisted, so after reload the next reservation is leaf 2 — the
        // reserved leaf is wasted, never reused.
        let mut ks2 = Mcpq1Keystore::load(&path).unwrap();
        assert_eq!(ks2.next_leaf(), 2);
        let r2 = ks2.reserve().unwrap();
        assert_eq!(r2.leaf, 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reserve_and_sign_advances_persisted_counter_and_verifies() {
        let path = temp_path("sign");
        let mut ks =
            Mcpq1Keystore::create(&path, uuid(), McpqPurpose::McqrL1Recovery, 4, seed()).unwrap();
        let msg = [7u8; 32];
        let (r0, root, sig0) = ks.reserve_and_sign(&msg).unwrap();
        assert_eq!(r0.leaf, 0);
        assert!(verify_hash_merkle_signature(&root, &msg, &sig0));
        assert_eq!(root, ks.root().unwrap());
        drop(ks);
        // The reservation was persisted before signing: after a reload the
        // next signature uses leaf 1, never leaf 0 again.
        let mut ks2 = Mcpq1Keystore::load(&path).unwrap();
        assert_eq!(ks2.next_leaf(), 1);
        let (r1, root2, sig1) = ks2.reserve_and_sign(&msg).unwrap();
        assert_eq!(r1.leaf, 1);
        assert_eq!(root2, root);
        assert!(verify_hash_merkle_signature(&root2, &msg, &sig1));
        assert_ne!(sig0.to_bytes(), sig1.to_bytes());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn depletion_warning_at_75pct_and_hard_lock_at_full() {
        let path = temp_path("deplete");
        let mut ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::McqrL1Recovery, 2, seed())
            .unwrap();
        // height 2 => 4 leaves; warning once next_leaf reaches 3 (75%).
        assert!(!ks.reserve().unwrap().depletion_warning);
        assert!(!ks.reserve().unwrap().depletion_warning);
        assert!(ks.reserve().unwrap().depletion_warning);
        assert!(ks.reserve().unwrap().depletion_warning);
        assert!(ks.reserve().is_err(), "hard lock at 2^h");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tamper_fails_closed() {
        let path = temp_path("tamper");
        let _ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotAttestation, 2, seed())
            .unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[24] ^= 0x01; // flip next_leaf bit
        std::fs::write(&path, &bytes).unwrap();
        assert!(Mcpq1Keystore::load(&path).is_err());
        let mut bytes2 = std::fs::read(&path).unwrap();
        bytes2.truncate(64); // truncation also fails closed
        std::fs::write(&path, &bytes2).unwrap();
        assert!(Mcpq1Keystore::load(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reserve_and_keypair_persists_reservation_and_matches_root() {
        let path = temp_path("rakp");
        let mut ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotAttestation, 3, seed())
            .unwrap();
        let root = ks.root().unwrap();
        let (r0, kp0) = ks.reserve_and_keypair().unwrap();
        assert_eq!(r0.leaf, 0);
        assert_eq!(kp0.root(), root);
        let sig = kp0.sign_at_leaf(r0.leaf, &[9u8; 32]).unwrap();
        assert!(verify_hash_merkle_signature(&root, &[9u8; 32], &sig));
        drop(ks);
        // Reservation was persisted before the keypair was handed out:
        // after a reload the next reservation is leaf 1, never leaf 0.
        let mut ks2 = Mcpq1Keystore::load(&path).unwrap();
        assert_eq!(ks2.next_leaf(), 1);
        let (r1, kp1) = ks2.reserve_and_keypair().unwrap();
        assert_eq!(r1.leaf, 1);
        assert_eq!(kp1.root(), root);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn same_seed_different_purpose_keystores_have_different_roots() {
        // Job step 4 regression: before slice 12 the keystore ignored its
        // purpose when deriving the tree, so an MCQR keystore and a WoT
        // keystore over the same seed shared one root.
        let p1 = temp_path("purpose-root-l1");
        let p2 = temp_path("purpose-root-wot");
        let ks1 = Mcpq1Keystore::create(&p1, uuid(), McpqPurpose::McqrL1Recovery, 4, seed())
            .unwrap();
        let ks2 = Mcpq1Keystore::create(&p2, uuid(), McpqPurpose::WotAttestation, 4, seed())
            .unwrap();
        assert_ne!(ks1.root().unwrap(), ks2.root().unwrap());
        let _ = std::fs::remove_file(&p1);
        let _ = std::fs::remove_file(&p2);
    }

    #[test]
    fn two_handles_same_file_never_share_a_leaf() {
        // Two independently loaded handles model two CLI processes
        // sharing one keystore file: the second reserving handle must
        // observe the first handle's persisted counter (exclusive lock
        // + reload-under-lock), never its stale in-memory value.
        let path = temp_path("two-handles");
        let _ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotAttestation, 3, seed())
            .unwrap();
        let mut a = Mcpq1Keystore::load(&path).unwrap();
        let mut b = Mcpq1Keystore::load(&path).unwrap();
        let ra = a.reserve().unwrap();
        let rb = b.reserve().unwrap();
        assert_eq!(ra.leaf, 0);
        assert_eq!(rb.leaf, 1, "stale handle must resync under the lock");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reserve_fails_closed_while_lock_is_held() {
        let path = temp_path("locked");
        let mut ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotAttestation, 2, seed())
            .unwrap();
        // Hold the keystore lock the way a concurrent signer would.
        let mut lock_os = path.clone().into_os_string();
        lock_os.push(".lock");
        let lock_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(PathBuf::from(lock_os))
            .unwrap();
        lock_file.try_lock().unwrap();
        assert!(ks.reserve().is_err(), "reserve must fail closed under lock contention");
        assert_eq!(ks.next_leaf(), 0, "failed reserve must not consume a leaf");
        drop(lock_file);
        assert_eq!(ks.reserve().unwrap().leaf, 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reserve_fails_closed_on_restored_backup() {
        let path = temp_path("backup");
        let mut ks = Mcpq1Keystore::create(&path, uuid(), McpqPurpose::WotAttestation, 2, seed())
            .unwrap();
        assert_eq!(ks.reserve().unwrap().leaf, 0);
        let stale = std::fs::read(&path).unwrap();
        assert_eq!(ks.reserve().unwrap().leaf, 1);
        // Simulate restoring yesterday's backup of the keystore file.
        std::fs::write(&path, &stale).unwrap();
        assert!(
            ks.reserve().is_err(),
            "a counter that moved backwards must fail closed"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn purpose_roundtrip_all_domains() {
        for (tag, purpose) in [
            ("p1", McpqPurpose::McqrL1Recovery),
            ("p2", McpqPurpose::WotAttestation),
            ("p3", McpqPurpose::WotBondDelegation),
        ] {
            let path = temp_path(tag);
            let _ks = Mcpq1Keystore::create(&path, uuid(), purpose, 1, seed()).unwrap();
            let loaded = Mcpq1Keystore::load(&path).unwrap();
            assert_eq!(loaded.purpose(), purpose);
            let _ = std::fs::remove_file(&path);
        }
        assert!(McpqPurpose::from_u8(0x00).is_err());
        assert!(McpqPurpose::from_u8(0x04).is_err());
    }
}
