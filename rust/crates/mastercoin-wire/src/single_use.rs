//! Canonical replay keys and a locked, append-only single-use store (SR-1).
//!
//! String-form replay keys (`"txid:vout"`, bare txids, WIF-dependent nonce text) alias:
//! uppercase hex, `":00"` vouts, or a BTC outpoint whose txid equals an Omni txid can each
//! name the same spend twice. Every key here is a fixed-byte newtype with one canonical
//! encoding, so equality is byte equality. [`SingleUseStore`] persists claims in an
//! append-only binary WAL guarded by an exclusive sibling lockfile: a claim is appended
//! and `sync_all()`-ed while the lock is held, before `Ok(())` is returned (reserve
//! before broadcast, fail closed on any corrupt or truncated byte). `std`-only.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::WireError;
use crate::hash::Sha256;
use crate::hex;

fn err(msg: impl Into<String>) -> WireError {
    WireError::InvalidPayload(msg.into())
}

// ---------------------------------------------------------------------------
// Canonical parsers
// ---------------------------------------------------------------------------

/// Parse exactly 64 chars of **lowercase** hex into a 32-byte txid. Uppercase is refused,
/// never normalized, so two spellings of one txid cannot both enter a replay set.
pub fn parse_txid_hex_lowercase(s: &str) -> Result<[u8; 32], WireError> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return Err(err(format!("txid hex must be 64 chars, got {}", b.len())));
    }
    let nib = |c: u8| -> Result<u8, WireError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(err(format!(
                "txid hex must be lowercase [0-9a-f], got 0x{:02x}",
                c
            ))),
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Ok(out)
}

/// Parse a canonical decimal `u32`: digits only, no sign, no leading zero unless the
/// value is exactly `"0"`, no overflow past `u32::MAX`.
pub fn parse_vout_canonical(s: &str) -> Result<u32, WireError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 10 {
        return Err(err(format!("vout must be 1..=10 digits, got {:?}", s)));
    }
    if b.len() > 1 && b[0] == b'0' {
        return Err(err(format!("vout has non-canonical leading zero: {:?}", s)));
    }
    let mut v: u32 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return Err(err(format!(
                "vout must be decimal digits only, got {:?}",
                s
            )));
        }
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add((c - b'0') as u32))
            .ok_or_else(|| err(format!("vout out of u32 range: {:?}", s)))?;
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// CanonicalOutpoint / CanonicalDepositKey
// ---------------------------------------------------------------------------

/// A BTC outpoint as fixed bytes: `txid (32B) || vout_u32_be (4B)` = 36 bytes.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct CanonicalOutpoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

impl CanonicalOutpoint {
    pub const ENCODED_LEN: usize = 36;

    pub fn new(txid: [u8; 32], vout: u32) -> Self {
        Self { txid, vout }
    }

    /// Parse the one canonical string form `"<64 lowercase hex>:<canonical decimal>"`.
    pub fn parse_str(s: &str) -> Result<Self, WireError> {
        let (txid_hex, vout_str) = s
            .split_once(':')
            .ok_or_else(|| err(format!("outpoint must be \"txid:vout\", got {:?}", s)))?;
        if vout_str.contains(':') {
            return Err(err(format!("outpoint has extra ':' separator: {:?}", s)));
        }
        Ok(Self::new(
            parse_txid_hex_lowercase(txid_hex)?,
            parse_vout_canonical(vout_str)?,
        ))
    }

    pub fn to_canonical_string(&self) -> String {
        format!("{}:{}", hex::encode(&self.txid), self.vout)
    }

    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[..32].copy_from_slice(&self.txid);
        out[32..].copy_from_slice(&self.vout.to_be_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(err(format!(
                "CanonicalOutpoint must be {} bytes, got {}",
                Self::ENCODED_LEN,
                bytes.len()
            )));
        }
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&bytes[..32]);
        Ok(Self::new(
            txid,
            u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
        ))
    }
}

/// Deposit replay key with an explicit domain tag, so an Omni txid can never alias a
/// BTC `txid:vout` whose txid happens to be equal: `OmniTx` encodes as `0x01 || txid`
/// (33 bytes), `BtcOutpoint` as `0x02 || txid || vout_be` (37 bytes).
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub enum CanonicalDepositKey {
    OmniTx([u8; 32]),
    BtcOutpoint(CanonicalOutpoint),
}

impl CanonicalDepositKey {
    pub const TAG_OMNI_TX: u8 = 0x01;
    pub const TAG_BTC_OUTPOINT: u8 = 0x02;
    pub const OMNI_TX_ENCODED_LEN: usize = 33;
    pub const BTC_OUTPOINT_ENCODED_LEN: usize = 37;

    pub fn omni_tx_from_hex(s: &str) -> Result<Self, WireError> {
        Ok(Self::OmniTx(parse_txid_hex_lowercase(s)?))
    }

    pub fn btc_outpoint_from_str(s: &str) -> Result<Self, WireError> {
        Ok(Self::BtcOutpoint(CanonicalOutpoint::parse_str(s)?))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::OmniTx(txid) => {
                let mut out = Vec::with_capacity(Self::OMNI_TX_ENCODED_LEN);
                out.push(Self::TAG_OMNI_TX);
                out.extend_from_slice(txid);
                out
            }
            Self::BtcOutpoint(op) => {
                let mut out = Vec::with_capacity(Self::BTC_OUTPOINT_ENCODED_LEN);
                out.push(Self::TAG_BTC_OUTPOINT);
                out.extend_from_slice(&op.to_bytes());
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        match bytes.first() {
            Some(&Self::TAG_OMNI_TX) if bytes.len() == Self::OMNI_TX_ENCODED_LEN => {
                let mut txid = [0u8; 32];
                txid.copy_from_slice(&bytes[1..]);
                Ok(Self::OmniTx(txid))
            }
            Some(&Self::TAG_BTC_OUTPOINT) if bytes.len() == Self::BTC_OUTPOINT_ENCODED_LEN => Ok(
                Self::BtcOutpoint(CanonicalOutpoint::from_bytes(&bytes[1..])?),
            ),
            _ => Err(err(format!(
                "CanonicalDepositKey: bad tag/length ({} bytes)",
                bytes.len()
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// NoncePoint33
// ---------------------------------------------------------------------------

/// Canonical ECDSA nonce point `R = k*G` as a 33-byte compressed secp256k1 point. This is
/// the burn-once identity of a nonce: it is invariant across all WIF network/compression
/// encodings of the signing key, unlike any text form of the key or address.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct NoncePoint33([u8; 33]);

impl NoncePoint33 {
    pub const ENCODED_LEN: usize = 33;

    pub fn from_array(bytes: [u8; 33]) -> Result<Self, WireError> {
        if bytes[0] != 0x02 && bytes[0] != 0x03 {
            return Err(err(format!(
                "NoncePoint33 prefix must be 0x02/0x03, got 0x{:02x}",
                bytes[0]
            )));
        }
        if bytes[1..].iter().all(|&b| b == 0) {
            return Err(err("NoncePoint33 x-coordinate must be non-zero"));
        }
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(err(format!(
                "NoncePoint33 must be {} bytes, got {}",
                Self::ENCODED_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; 33];
        arr.copy_from_slice(bytes);
        Self::from_array(arr)
    }

    pub fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; 33] {
        self.0
    }
}

// ---------------------------------------------------------------------------
// WotsLeafKey / WotsLeafPinSet
// ---------------------------------------------------------------------------

/// One WOTS+ one-time leaf under one PQ root: `pq_root (32B) || leaf_index_u32_be` = 36 bytes.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct WotsLeafKey {
    pub pq_root: [u8; 32],
    pub leaf_index: u32,
}

impl WotsLeafKey {
    pub const ENCODED_LEN: usize = 36;

    pub fn new(pq_root: [u8; 32], leaf_index: u32) -> Self {
        Self {
            pq_root,
            leaf_index,
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[..32].copy_from_slice(&self.pq_root);
        out[32..].copy_from_slice(&self.leaf_index.to_be_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(err(format!(
                "WotsLeafKey must be {} bytes, got {}",
                Self::ENCODED_LEN,
                bytes.len()
            )));
        }
        let mut pq_root = [0u8; 32];
        pq_root.copy_from_slice(&bytes[..32]);
        Ok(Self::new(
            pq_root,
            u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
        ))
    }
}

/// Hard cap on pinned WOTS leaves, checked before any allocation from untrusted bytes.
pub const MAX_WOTS_LEAF_PINS: usize = 65_536;

const PIN_SNAPSHOT_MAGIC: &[u8; 6] = b"MCLP1\0";
const PIN_SNAPSHOT_ENTRY_LEN: usize = WotsLeafKey::ENCODED_LEN + 32;

/// In-memory leaf -> message-digest pin set. A leaf may be pinned to exactly one digest
/// for the life of the set; re-pinning the same digest is idempotent, any second digest
/// (or a full set) fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WotsLeafPinSet {
    pins: BTreeMap<WotsLeafKey, [u8; 32]>,
    capacity: usize,
}

impl Default for WotsLeafPinSet {
    fn default() -> Self {
        Self::new()
    }
}

impl WotsLeafPinSet {
    pub fn new() -> Self {
        Self::with_capacity(MAX_WOTS_LEAF_PINS)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            pins: BTreeMap::new(),
            capacity: capacity.min(MAX_WOTS_LEAF_PINS),
        }
    }

    pub fn len(&self) -> usize {
        self.pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    pub fn get(&self, key: &WotsLeafKey) -> Option<&[u8; 32]> {
        self.pins.get(key)
    }

    pub fn pin_or_verify(
        &mut self,
        key: WotsLeafKey,
        msg_digest: [u8; 32],
    ) -> Result<(), WireError> {
        match self.pins.get(&key) {
            Some(existing) if *existing == msg_digest => Ok(()),
            Some(_) => Err(err(format!(
                "WOTS leaf {} under root {} already pinned to a different digest",
                key.leaf_index,
                hex::encode(&key.pq_root)
            ))),
            None if self.pins.len() >= self.capacity => Err(err(format!(
                "WotsLeafPinSet capacity {} reached",
                self.capacity
            ))),
            None => {
                self.pins.insert(key, msg_digest);
                Ok(())
            }
        }
    }

    /// Snapshot: `MAGIC (6B) || count_u32_be || (key 36B || digest 32B)*`, keys strictly
    /// increasing (BTreeMap order). Decoding caps `count` before allocating and refuses
    /// any non-canonical ordering, truncation, or trailing byte.
    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 4 + self.pins.len() * PIN_SNAPSHOT_ENTRY_LEN);
        out.extend_from_slice(PIN_SNAPSHOT_MAGIC);
        out.extend_from_slice(&(self.pins.len() as u32).to_be_bytes());
        for (key, digest) in &self.pins {
            out.extend_from_slice(&key.to_bytes());
            out.extend_from_slice(digest);
        }
        out
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        Self::from_snapshot_bytes_capped(bytes, MAX_WOTS_LEAF_PINS)
    }

    pub fn from_snapshot_bytes_capped(bytes: &[u8], capacity: usize) -> Result<Self, WireError> {
        let capacity = capacity.min(MAX_WOTS_LEAF_PINS);
        if bytes.len() < 10 || &bytes[..6] != PIN_SNAPSHOT_MAGIC {
            return Err(err("WotsLeafPinSet snapshot: bad magic"));
        }
        let count = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        if count > capacity {
            return Err(err(format!(
                "WotsLeafPinSet snapshot count {} exceeds cap {}",
                count, capacity
            )));
        }
        if bytes.len() != 10 + count * PIN_SNAPSHOT_ENTRY_LEN {
            return Err(err(format!(
                "WotsLeafPinSet snapshot: expected {} bytes for count {}, got {}",
                10 + count * PIN_SNAPSHOT_ENTRY_LEN,
                count,
                bytes.len()
            )));
        }
        let mut set = Self::with_capacity(capacity);
        let mut prev: Option<WotsLeafKey> = None;
        for i in 0..count {
            let off = 10 + i * PIN_SNAPSHOT_ENTRY_LEN;
            let key = WotsLeafKey::from_bytes(&bytes[off..off + WotsLeafKey::ENCODED_LEN])?;
            if prev.map_or(false, |p| key <= p) {
                return Err(err("WotsLeafPinSet snapshot: keys not strictly increasing"));
            }
            prev = Some(key);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(
                &bytes[off + WotsLeafKey::ENCODED_LEN..off + PIN_SNAPSHOT_ENTRY_LEN],
            );
            set.pins.insert(key, digest);
        }
        Ok(set)
    }
}

// ---------------------------------------------------------------------------
// SingleUseStore: locked append-only WAL
// ---------------------------------------------------------------------------

const STORE_MAGIC: &[u8; 6] = b"MCSU1\0";
const RECORD_KIND_BURN_NONCE: u8 = 0x01;
const RECORD_KIND_PIN_DIGEST: u8 = 0x02;
/// Refuse to load (or allocate for) a WAL larger than this; checked from metadata first.
pub const MAX_SINGLE_USE_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOCK_ATTEMPTS: u32 = 100;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(10);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Record {
    BurnNonce(NoncePoint33),
    PinDigest(WotsLeafKey, [u8; 32]),
}

fn record_tag(kind: u8, key: &[u8], digest: &[u8; 32]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(&[kind, key.len() as u8]);
    h.update(key);
    h.update(digest);
    let full = h.finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&full[..8]);
    tag
}

fn encode_record(kind: u8, key: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + key.len() + 32 + 8);
    out.push(kind);
    out.push(key.len() as u8);
    out.extend_from_slice(key);
    out.extend_from_slice(digest);
    out.extend_from_slice(&record_tag(kind, key, digest));
    out
}

/// Verify every frame. Any corrupt, truncated, duplicated, or conflicting record is an
/// error: nothing in the WAL is ever skipped or ignored.
fn parse_records(bytes: &[u8]) -> Result<Vec<Record>, WireError> {
    if bytes.len() < STORE_MAGIC.len() || &bytes[..STORE_MAGIC.len()] != STORE_MAGIC {
        return Err(err("SingleUseStore: bad or truncated magic header"));
    }
    let mut records = Vec::new();
    let mut burned: Vec<NoncePoint33> = Vec::new();
    let mut pins: BTreeMap<WotsLeafKey, [u8; 32]> = BTreeMap::new();
    let mut off = STORE_MAGIC.len();
    while off < bytes.len() {
        if bytes.len() - off < 2 {
            return Err(err("SingleUseStore: truncated record header"));
        }
        let kind = bytes[off];
        let key_len = bytes[off + 1] as usize;
        let expected_key_len = match kind {
            RECORD_KIND_BURN_NONCE => NoncePoint33::ENCODED_LEN,
            RECORD_KIND_PIN_DIGEST => WotsLeafKey::ENCODED_LEN,
            _ => {
                return Err(err(format!(
                    "SingleUseStore: unknown record kind 0x{:02x}",
                    kind
                )))
            }
        };
        if key_len != expected_key_len {
            return Err(err(format!(
                "SingleUseStore: kind 0x{:02x} key_len {} != {}",
                kind, key_len, expected_key_len
            )));
        }
        let rec_len = 2 + key_len + 32 + 8;
        if bytes.len() - off < rec_len {
            return Err(err("SingleUseStore: truncated record"));
        }
        let key = &bytes[off + 2..off + 2 + key_len];
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[off + 2 + key_len..off + 2 + key_len + 32]);
        let tag = &bytes[off + 2 + key_len + 32..off + rec_len];
        if tag != record_tag(kind, key, &digest) {
            return Err(err("SingleUseStore: record tag mismatch (corrupt)"));
        }
        match kind {
            RECORD_KIND_BURN_NONCE => {
                if digest != [0u8; 32] {
                    return Err(err("SingleUseStore: burn record with non-zero digest"));
                }
                let nonce = NoncePoint33::from_bytes(key)?;
                if burned.contains(&nonce) {
                    return Err(err("SingleUseStore: duplicate burn record (corrupt)"));
                }
                burned.push(nonce);
                records.push(Record::BurnNonce(nonce));
            }
            _ => {
                let leaf = WotsLeafKey::from_bytes(key)?;
                match pins.insert(leaf, digest) {
                    Some(prev) if prev == digest => {
                        return Err(err("SingleUseStore: duplicate pin record (corrupt)"))
                    }
                    Some(_) => {
                        return Err(err("SingleUseStore: conflicting pin digests (corrupt)"))
                    }
                    None => records.push(Record::PinDigest(leaf, digest)),
                }
            }
        }
        off += rec_len;
    }
    Ok(records)
}

/// Exclusive lockfile guard. The lock is the file's existence (`create_new`), so there is
/// no check-then-create window between processes. A leftover lockfile after a crash
/// fails closed: claims refuse until an operator removes `<path>.lock`.
struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn io_err(context: &str, e: std::io::Error) -> WireError {
    err(format!("SingleUseStore {}: {}", context, e))
}

/// Append-only single-use WAL at `<path>`, serialized across processes by `<path>.lock`.
pub struct SingleUseStore {
    path: PathBuf,
}

impl SingleUseStore {
    /// Open (creating with header if absent) and fully verify the store. A pre-existing
    /// empty, truncated, or corrupt file is refused, never silently reinitialized.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WireError> {
        let store = Self {
            path: path.as_ref().to_path_buf(),
        };
        let _lock = store.acquire_lock()?;
        store.ensure_initialized_and_verified()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        let mut s = self.path.clone().into_os_string();
        s.push(".lock");
        PathBuf::from(s)
    }

    fn acquire_lock(&self) -> Result<LockGuard, WireError> {
        let lock_path = self.lock_path();
        for _ in 0..MAX_LOCK_ATTEMPTS {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={}", std::process::id());
                    return Ok(LockGuard { path: lock_path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(LOCK_RETRY_DELAY);
                }
                Err(e) => return Err(io_err("lock", e)),
            }
        }
        Err(err(format!(
            "SingleUseStore: lock {} held by another process (fail closed)",
            lock_path.display()
        )))
    }

    fn ensure_initialized_and_verified(&self) -> Result<Vec<Record>, WireError> {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.path)
        {
            Ok(mut f) => {
                f.write_all(STORE_MAGIC).map_err(|e| io_err("init", e))?;
                f.sync_all().map_err(|e| io_err("init sync", e))?;
                Ok(Vec::new())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self.read_and_verify(),
            Err(e) => Err(io_err("create", e)),
        }
    }

    fn read_and_verify(&self) -> Result<Vec<Record>, WireError> {
        let meta = std::fs::metadata(&self.path).map_err(|e| io_err("stat", e))?;
        if meta.len() > MAX_SINGLE_USE_STORE_BYTES {
            return Err(err(format!(
                "SingleUseStore: {} bytes exceeds cap {}",
                meta.len(),
                MAX_SINGLE_USE_STORE_BYTES
            )));
        }
        let mut f = File::open(&self.path).map_err(|e| io_err("open", e))?;
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        f.read_to_end(&mut bytes).map_err(|e| io_err("read", e))?;
        parse_records(&bytes)
    }

    fn append_and_sync(&self, frame: &[u8]) -> Result<(), WireError> {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|e| io_err("append open", e))?;
        f.seek(SeekFrom::End(0))
            .map_err(|e| io_err("append seek", e))?;
        f.write_all(frame).map_err(|e| io_err("append write", e))?;
        f.sync_all().map_err(|e| io_err("append sync", e))?;
        Ok(())
    }

    /// Burn `nonce` forever. Returns `Ok(())` only after the burn record is appended and
    /// synced under the lock; a nonce already present (by any handle or process) refuses.
    pub fn claim_burn_once(&self, nonce: NoncePoint33) -> Result<(), WireError> {
        let _lock = self.acquire_lock()?;
        let records = self.ensure_initialized_and_verified()?;
        if records
            .iter()
            .any(|r| matches!(r, Record::BurnNonce(n) if *n == nonce))
        {
            return Err(err("SingleUseStore: nonce point already burned"));
        }
        self.append_and_sync(&encode_record(
            RECORD_KIND_BURN_NONCE,
            nonce.as_bytes(),
            &[0u8; 32],
        ))
    }

    /// Read-only check whether `nonce` was already burned. Never burns anything.
    pub fn is_nonce_burned(&self, nonce: NoncePoint33) -> Result<bool, WireError> {
        let _lock = self.acquire_lock()?;
        let records = self.ensure_initialized_and_verified()?;
        Ok(records
            .iter()
            .any(|r| matches!(r, Record::BurnNonce(n) if *n == nonce)))
    }

    /// All burned nonce points, in WAL order. Read-only; never burns anything.
    pub fn burned_nonces(&self) -> Result<Vec<NoncePoint33>, WireError> {
        let _lock = self.acquire_lock()?;
        let records = self.ensure_initialized_and_verified()?;
        Ok(records
            .iter()
            .filter_map(|r| match r {
                Record::BurnNonce(n) => Some(*n),
                _ => None,
            })
            .collect())
    }

    /// All `(leaf, digest)` pins, in WAL order. Read-only; never pins anything.
    pub fn pinned_digests(&self) -> Result<Vec<(WotsLeafKey, [u8; 32])>, WireError> {
        let _lock = self.acquire_lock()?;
        let records = self.ensure_initialized_and_verified()?;
        Ok(records
            .iter()
            .filter_map(|r| match r {
                Record::PinDigest(k, d) => Some((*k, *d)),
                _ => None,
            })
            .collect())
    }

    /// Digest `leaf` is pinned to, if any. Read-only.
    pub fn pinned_digest(&self, leaf: WotsLeafKey) -> Result<Option<[u8; 32]>, WireError> {
        Ok(self
            .pinned_digests()?
            .into_iter()
            .find(|(k, _)| *k == leaf)
            .map(|(_, d)| d))
    }

    /// Anti-resurrection check for recovery/rebuild: `self` (a recovered store) must
    /// contain every burn and pin in `prior`. A recovered subset would re-issue a
    /// consumed nonce or leaf, so any missing or conflicting record refuses. The
    /// store is append-only and has no unwind: a reorg can never call this in reverse.
    pub fn ensure_superset_of(&self, prior: &SingleUseStore) -> Result<(), WireError> {
        let mine_burned = self.burned_nonces()?;
        let mine_pins = self.pinned_digests()?;
        for n in prior.burned_nonces()? {
            if !mine_burned.contains(&n) {
                return Err(err(
                    "SingleUseStore: recovered state is missing a burned nonce (resurrection refused)",
                ));
            }
        }
        for (leaf, digest) in prior.pinned_digests()? {
            match mine_pins.iter().find(|(k, _)| *k == leaf) {
                Some((_, d)) if *d == digest => {}
                _ => {
                    return Err(err(
                        "SingleUseStore: recovered state is missing or conflicts with a pinned WOTS leaf (resurrection refused)",
                    ))
                }
            }
        }
        Ok(())
    }

    /// Pin `leaf` to `digest`. Idempotent if `(leaf, digest)` is already recorded;
    /// refuses if `leaf` is pinned to any other digest. Synced under the lock before `Ok`.
    pub fn claim_pin_digest(&self, leaf: WotsLeafKey, digest: [u8; 32]) -> Result<(), WireError> {
        let _lock = self.acquire_lock()?;
        let records = self.ensure_initialized_and_verified()?;
        for r in &records {
            if let Record::PinDigest(k, d) = r {
                if *k == leaf {
                    return if *d == digest {
                        Ok(())
                    } else {
                        Err(err(
                            "SingleUseStore: WOTS leaf already pinned to a different digest",
                        ))
                    };
                }
            }
        }
        self.append_and_sync(&encode_record(
            RECORD_KIND_PIN_DIGEST,
            &leaf.to_bytes(),
            &digest,
        ))
    }
}
