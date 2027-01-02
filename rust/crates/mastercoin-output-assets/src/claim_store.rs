//! Persistent, OS-file-locked, append-only hash-chained local claim registry
//! preventing a local minting process from creating or broadcasting a second
//! mint for the same confirmed Omni lock (including across restarts).
//!
//! Uses [`CanonicalDepositKey`] and [`CanonicalOutpoint`] from
//! `mastercoin_wire::single_use` so lock outpoints have a single fixed-byte
//! canonical representation.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mastercoin_wire::hash::{sha256, Sha256};
use mastercoin_wire::single_use::{CanonicalDepositKey, CanonicalOutpoint};

use crate::{AssetNetwork, OutputAssetError};

/// Magic header for the hash-chained local mint claim WAL.
pub const CLAIM_STORE_MAGIC: &[u8; 8] = b"MCOACL1\0";
/// Hard upper bound on a claim WAL file before reading into memory (16 MiB).
pub const MAX_CLAIM_STORE_BYTES: u64 = 16 * 1024 * 1024;

const MAX_LOCK_ATTEMPTS: u32 = 100;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(10);

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
struct ClaimEntryKey {
    network: AssetNetwork,
    genesis_hash: [u8; 32],
    deposit_key: [u8; CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN],
}

/// Persistent local mint-claim registry backed by a hash-chained WAL file.
#[derive(Clone, Debug)]
pub struct MintClaimStore {
    path: PathBuf,
}

struct LockedFile(File);

impl LockedFile {
    fn lock(file: File) -> Result<Self, OutputAssetError> {
        lock_file_bounded(&file)?;
        Ok(Self(file))
    }

    fn as_file(&self) -> &File {
        &self.0
    }

    fn as_file_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn genesis_chain_head() -> [u8; 32] {
    sha256(CLAIM_STORE_MAGIC)
}

fn frame_chain_hash(prev_chain: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_chain);
    h.update(&seq.to_be_bytes());
    h.update(body);
    h.finalize()
}

fn encode_claim_frame(
    prev_chain: &[u8; 32],
    seq: u64,
    key: &ClaimEntryKey,
    mint_commitment: &[u8; 32],
) -> (Vec<u8>, [u8; 32]) {
    let net_tag = key.network.canonical_tag().as_bytes();
    let mut body = Vec::with_capacity(1 + net_tag.len() + 32 + 37 + 32);
    body.push(net_tag.len() as u8);
    body.extend_from_slice(net_tag);
    body.extend_from_slice(&key.genesis_hash);
    body.extend_from_slice(&key.deposit_key);
    body.extend_from_slice(mint_commitment);

    let next_chain = frame_chain_hash(prev_chain, seq, &body);
    let mut frame = Vec::with_capacity(8 + body.len() + 32);
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&next_chain);
    (frame, next_chain)
}

fn parse_claim_wal(bytes: &[u8]) -> Result<(BTreeSet<ClaimEntryKey>, u64, [u8; 32]), OutputAssetError> {
    if bytes.len() < CLAIM_STORE_MAGIC.len() || &bytes[..CLAIM_STORE_MAGIC.len()] != CLAIM_STORE_MAGIC {
        return Err(OutputAssetError::ClaimStoreCorrupt(
            "bad or truncated claim store magic header".to_string(),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut seq_expected: u64 = 0;
    let mut chain = genesis_chain_head();
    let mut pos = CLAIM_STORE_MAGIC.len();

    while pos < bytes.len() {
        if bytes.len() - pos < 9 {
            return Err(OutputAssetError::ClaimStoreCorrupt(
                "truncated claim frame header".to_string(),
            ));
        }
        let seq = u64::from_be_bytes(bytes[pos..pos + 8].try_into().expect("8 bytes"));
        if seq != seq_expected {
            return Err(OutputAssetError::ClaimStoreCorrupt(format!(
                "claim frame sequence {seq} != expected {seq_expected}"
            )));
        }
        let net_len = bytes[pos + 8] as usize;
        if net_len == 0 || net_len > 16 {
            return Err(OutputAssetError::ClaimStoreCorrupt(format!(
                "invalid network tag length {net_len}"
            )));
        }
        let body_len = 1 + net_len + 32 + CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN + 32;
        let frame_len = 8 + body_len + 32;
        if bytes.len() - pos < frame_len {
            return Err(OutputAssetError::ClaimStoreCorrupt(
                "truncated claim frame body".to_string(),
            ));
        }
        let body = &bytes[pos + 8..pos + 8 + body_len];
        let stored_chain = &bytes[pos + 8 + body_len..pos + frame_len];
        let expected_chain = frame_chain_hash(&chain, seq, body);
        if stored_chain != expected_chain {
            return Err(OutputAssetError::ClaimStoreCorrupt(
                "claim store hash-chain mismatch".to_string(),
            ));
        }

        let net_str = std::str::from_utf8(&body[1..1 + net_len]).map_err(|_| {
            OutputAssetError::ClaimStoreCorrupt("non-UTF8 network tag in claim store".to_string())
        })?;
        let network = AssetNetwork::from_chain_tag(net_str).map_err(|_| {
            OutputAssetError::ClaimStoreCorrupt(format!(
                "unknown network tag {net_str:?} in claim store"
            ))
        })?;

        let off_gen = 1 + net_len;
        let mut genesis_hash = [0u8; 32];
        genesis_hash.copy_from_slice(&body[off_gen..off_gen + 32]);

        let off_dep = off_gen + 32;
        let dep_slice = &body[off_dep..off_dep + CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN];
        match CanonicalDepositKey::from_bytes(dep_slice) {
            Ok(CanonicalDepositKey::BtcOutpoint(_)) => {}
            _ => {
                return Err(OutputAssetError::ClaimStoreCorrupt(
                    "invalid CanonicalDepositKey in claim store".to_string(),
                ));
            }
        }
        let mut deposit_key = [0u8; CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN];
        deposit_key.copy_from_slice(dep_slice);

        let entry = ClaimEntryKey {
            network,
            genesis_hash,
            deposit_key,
        };
        if !seen.insert(entry) {
            return Err(OutputAssetError::ClaimStoreCorrupt(
                "duplicate lock claim entry inside WAL".to_string(),
            ));
        }

        chain = expected_chain;
        seq_expected = seq_expected
            .checked_add(1)
            .ok_or_else(|| OutputAssetError::ClaimStoreCorrupt("claim seq overflow".to_string()))?;
        pos += frame_len;
    }

    Ok((seen, seq_expected, chain))
}

fn lock_file_bounded(file: &File) -> Result<(), OutputAssetError> {
    for _ in 0..MAX_LOCK_ATTEMPTS {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(LOCK_RETRY_DELAY),
            Err(TryLockError::Error(e)) => {
                return Err(OutputAssetError::ClaimStoreCorrupt(format!(
                    "failed to lock claim store: {e}"
                )));
            }
        }
    }
    Err(OutputAssetError::ClaimStoreCorrupt(
        "claim store is locked by another process".to_string(),
    ))
}

fn check_not_symlink(path: &Path) -> Result<(), OutputAssetError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OutputAssetError::ClaimStoreCorrupt(
                    "refusing symlinked claim store path".to_string(),
                ));
            }
            if !meta.is_file() {
                return Err(OutputAssetError::ClaimStoreCorrupt(
                    "claim store path is not a regular file".to_string(),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OutputAssetError::ClaimStoreCorrupt(format!(
            "stat claim store failed: {e}"
        ))),
    }
}

impl MintClaimStore {
    /// Open an existing claim WAL or initialize a fresh one at `path`.
    /// Immediately verifies the full hash chain on disk so a corrupt store
    /// fails closed before any mint preparation proceeds.
    pub fn open_or_create(path: impl Into<PathBuf>) -> Result<Self, OutputAssetError> {
        let path = path.into();
        check_not_symlink(&path)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    OutputAssetError::ClaimStoreCorrupt(format!(
                        "failed to create claim store parent directory: {e}"
                    ))
                })?;
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("failed to open claim store: {e}"))
        })?;
        let mut locked = LockedFile::lock(file)?;

        let len = locked
            .as_file()
            .metadata()
            .map_err(|e| OutputAssetError::ClaimStoreCorrupt(format!("metadata failed: {e}")))?
            .len();
        if len > MAX_CLAIM_STORE_BYTES {
            return Err(OutputAssetError::ClaimStoreCorrupt(format!(
                "claim store size {len} exceeds maximum {MAX_CLAIM_STORE_BYTES}"
            )));
        }
        if len == 0 {
            locked.as_file_mut().write_all(CLAIM_STORE_MAGIC).map_err(|e| {
                OutputAssetError::ClaimStoreCorrupt(format!("write magic failed: {e}"))
            })?;
            locked.as_file().sync_all().map_err(|e| {
                OutputAssetError::ClaimStoreCorrupt(format!("sync magic failed: {e}"))
            })?;
        } else {
            let mut buf = Vec::with_capacity(len as usize);
            locked.as_file_mut().seek(SeekFrom::Start(0)).map_err(|e| {
                OutputAssetError::ClaimStoreCorrupt(format!("seek claim store failed: {e}"))
            })?;
            locked.as_file_mut().read_to_end(&mut buf).map_err(|e| {
                OutputAssetError::ClaimStoreCorrupt(format!("read claim store failed: {e}"))
            })?;
            let _ = parse_claim_wal(&buf)?;
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Check whether `lock_outpoint` has already been claimed locally without modifying the WAL.
    pub fn is_claimed(
        &self,
        network: AssetNetwork,
        genesis_hash: &[u8; 32],
        lock_outpoint: CanonicalOutpoint,
    ) -> Result<bool, OutputAssetError> {
        check_not_symlink(&self.path)?;
        let file = OpenOptions::new().read(true).open(&self.path).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("failed to open claim store: {e}"))
        })?;
        let mut locked = LockedFile::lock(file)?;

        let len = locked
            .as_file()
            .metadata()
            .map_err(|e| OutputAssetError::ClaimStoreCorrupt(format!("metadata failed: {e}")))?
            .len();
        if len > MAX_CLAIM_STORE_BYTES {
            return Err(OutputAssetError::ClaimStoreCorrupt(format!(
                "claim store size {len} exceeds maximum {MAX_CLAIM_STORE_BYTES}"
            )));
        }
        let mut buf = Vec::with_capacity(len as usize);
        locked.as_file_mut().read_to_end(&mut buf).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("read claim store failed: {e}"))
        })?;
        let (seen, _, _) = parse_claim_wal(&buf)?;
        let dep_bytes = CanonicalDepositKey::BtcOutpoint(lock_outpoint).to_bytes();
        let mut deposit_key = [0u8; CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN];
        deposit_key.copy_from_slice(&dep_bytes);
        Ok(seen.contains(&ClaimEntryKey {
            network,
            genesis_hash: *genesis_hash,
            deposit_key,
        }))
    }

    /// Atomically reserve `lock_outpoint` in the local WAL before creating or
    /// broadcasting a mint transaction. Fails closed with
    /// [`OutputAssetError::LockAlreadyClaimed`] if already present.
    pub fn claim_lock(
        &self,
        network: AssetNetwork,
        genesis_hash: &[u8; 32],
        lock_outpoint: CanonicalOutpoint,
        mint_commitment: &[u8; 32],
    ) -> Result<(), OutputAssetError> {
        check_not_symlink(&self.path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| {
                OutputAssetError::ClaimStoreCorrupt(format!("failed to open claim store: {e}"))
            })?;
        let mut locked = LockedFile::lock(file)?;

        let len = locked
            .as_file()
            .metadata()
            .map_err(|e| OutputAssetError::ClaimStoreCorrupt(format!("metadata failed: {e}")))?
            .len();
        if len > MAX_CLAIM_STORE_BYTES {
            return Err(OutputAssetError::ClaimStoreCorrupt(format!(
                "claim store size {len} exceeds maximum {MAX_CLAIM_STORE_BYTES}"
            )));
        }
        let mut buf = Vec::with_capacity(len as usize);
        locked.as_file_mut().seek(SeekFrom::Start(0)).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("seek claim store failed: {e}"))
        })?;
        locked.as_file_mut().read_to_end(&mut buf).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("read claim store failed: {e}"))
        })?;
        let (seen, next_seq, chain_head) = parse_claim_wal(&buf)?;

        let dep_bytes = CanonicalDepositKey::BtcOutpoint(lock_outpoint).to_bytes();
        let mut deposit_key = [0u8; CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN];
        deposit_key.copy_from_slice(&dep_bytes);
        let entry = ClaimEntryKey {
            network,
            genesis_hash: *genesis_hash,
            deposit_key,
        };
        if seen.contains(&entry) {
            return Err(OutputAssetError::LockAlreadyClaimed(
                lock_outpoint.to_canonical_string(),
            ));
        }

        let (frame, _) = encode_claim_frame(&chain_head, next_seq, &entry, mint_commitment);
        locked.as_file_mut().seek(SeekFrom::End(0)).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("seek end of claim store failed: {e}"))
        })?;
        locked.as_file_mut().write_all(&frame).map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("append claim frame failed: {e}"))
        })?;
        locked.as_file().sync_all().map_err(|e| {
            OutputAssetError::ClaimStoreCorrupt(format!("sync claim frame failed: {e}"))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "mcoa-claim-store-{}-{}-{}.wal",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[test]
    fn claim_store_rejects_second_claim_and_persists_across_reopen() {
        let path = temp_store_path("persist");
        let store = MintClaimStore::open_or_create(&path).unwrap();
        let genesis = [0x11u8; 32];
        let op1 = CanonicalOutpoint::new([0x22u8; 32], 1);
        let op2 = CanonicalOutpoint::new([0x22u8; 32], 2);

        assert!(!store.is_claimed(AssetNetwork::Regtest, &genesis, op1).unwrap());
        store
            .claim_lock(AssetNetwork::Regtest, &genesis, op1, &[0xaa; 32])
            .unwrap();
        assert!(store.is_claimed(AssetNetwork::Regtest, &genesis, op1).unwrap());

        // Same outpoint rejected immediately in same handle.
        assert!(matches!(
            store.claim_lock(AssetNetwork::Regtest, &genesis, op1, &[0xbb; 32]),
            Err(OutputAssetError::LockAlreadyClaimed(_))
        ));

        // Reopen fresh handle (simulating CLI/process restart): still rejected.
        let reopened = MintClaimStore::open_or_create(&path).unwrap();
        assert!(matches!(
            reopened.claim_lock(AssetNetwork::Regtest, &genesis, op1, &[0xcc; 32]),
            Err(OutputAssetError::LockAlreadyClaimed(_))
        ));

        // Different vout on same txid is a distinct CanonicalOutpoint and succeeds.
        reopened
            .claim_lock(AssetNetwork::Regtest, &genesis, op2, &[0xdd; 32])
            .unwrap();

        // Tampering a byte in the WAL fails closed on open/claim.
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&path, &raw).unwrap();
        assert!(matches!(
            MintClaimStore::open_or_create(&path),
            Err(OutputAssetError::ClaimStoreCorrupt(_))
        ));

        let _ = fs::remove_file(&path);
    }
}
