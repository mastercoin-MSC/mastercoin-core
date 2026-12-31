//! Canonical replay keys and a locked, append-only single-use store (SR-1).
//!
//! String-form replay keys (`"txid:vout"`, bare txids, WIF-dependent nonce text) alias:
//! uppercase hex, `":00"` vouts, or a BTC outpoint whose txid equals an Omni txid can each
//! name the same spend twice. Every key here is a fixed-byte newtype with one canonical
//! encoding, so equality is byte equality. [`SingleUseStore`] persists claims in an
//! append-only binary WAL guarded by an OS-level lock on the store file itself: a claim
//! is appended and `sync_all()`-ed while the lock is held, before `Ok(())` is returned
//! (reserve before broadcast, fail closed on any corrupt or truncated byte). A missing
//! store is an error; only the explicit `create*` constructors make a new one. `std`-only.
//!
//! The store file's identity `(st_dev, st_ino)` (Windows: volume serial + file index)
//! is pinned at create/open, the file is opened without following symlinks and must be
//! a regular file with exactly one hard link, and the path must still name the locked
//! inode after the lock is taken — so renaming or symlink-retargeting the path onto a
//! snapshot copy cannot split the lock or roll the registry back under a live handle.
//! The creating/opening handle **keeps the pinned file descriptor open** for its
//! lifetime: dropping it would let Unix ext4/FFS reuse `(st_dev, st_ino)` after
//! unlink+recreate, so a live handle could accept a snapshot rollback. WAL frames
//! (format v2) are hash-chained (`SHA256(prev_chain || seq_be || body)`), so
//! excising or reordering a middle frame is detected on the next open; the old
//! unchained v1 format is refused, never silently accepted.
//!
//! An offline restore of an older WAL, while no signer holds the store, is not
//! detected: the hash chain is unkeyed and has no external length or head anchor.
//! Restoring a backup therefore looks like a legitimate older state and can
//! resurrect spent leaves or nonces.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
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

/// Canonical ECDSA nonce point `R = k*G`, keyed on the **x-coordinate only**. The scalars
/// `k` and `n-k` give `R` and `-R`: same x, opposite compressed prefix (`0x02`/`0x03`),
/// and either one leaks the signing key when paired with the other, so both prefixes
/// canonicalize to `0x02 || x` here and map to the same burn claim. This identity is
/// invariant across all WIF network/compression encodings of the signing key, unlike
/// any text form of the key or address.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct NoncePoint33([u8; 33]);

impl NoncePoint33 {
    pub const ENCODED_LEN: usize = 33;

    pub fn from_array(mut bytes: [u8; 33]) -> Result<Self, WireError> {
        if bytes[0] != 0x02 && bytes[0] != 0x03 {
            return Err(err(format!(
                "NoncePoint33 prefix must be 0x02/0x03, got 0x{:02x}",
                bytes[0]
            )));
        }
        if bytes[1..].iter().all(|&b| b == 0) {
            return Err(err("NoncePoint33 x-coordinate must be non-zero"));
        }
        bytes[0] = 0x02; // R and -R (k and n-k) are one burn: x-coordinate only.
        Ok(Self(bytes))
    }

    /// The 32-byte x-coordinate that is the burn identity.
    pub fn x_bytes(&self) -> &[u8; 32] {
        self.0[1..].try_into().expect("33-byte point has 32-byte x")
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

    /// Snapshot: `MAGIC (6B) || count_u32_be || (key 36B || digest 32B)* ||
    /// sha256(all preceding bytes) (32B)`, keys strictly increasing
    /// (BTreeMap order). Decoding caps `count` before allocating and
    /// refuses any non-canonical ordering, truncation, trailing byte, or
    /// checksum mismatch — a same-length digest bitflip must not load.
    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 4 + self.pins.len() * PIN_SNAPSHOT_ENTRY_LEN + 32);
        out.extend_from_slice(PIN_SNAPSHOT_MAGIC);
        out.extend_from_slice(&(self.pins.len() as u32).to_be_bytes());
        for (key, digest) in &self.pins {
            out.extend_from_slice(&key.to_bytes());
            out.extend_from_slice(digest);
        }
        let checksum = sha256_of(&out);
        out.extend_from_slice(&checksum);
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
        if bytes.len() != 10 + count * PIN_SNAPSHOT_ENTRY_LEN + 32 {
            return Err(err(format!(
                "WotsLeafPinSet snapshot: expected {} bytes for count {}, got {}",
                10 + count * PIN_SNAPSHOT_ENTRY_LEN + 32,
                count,
                bytes.len()
            )));
        }
        let (body, checksum) = bytes.split_at(bytes.len() - 32);
        if sha256_of(body) != checksum {
            return Err(err("WotsLeafPinSet snapshot: checksum mismatch"));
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

/// WAL format v2: hash-chained frames (see [`encode_record`]). The v1 magic
/// (`MCSU1\0`, independent 64-bit per-frame tags) is refused fail-closed so a
/// middle frame excised from an old WAL can never be loaded as valid state.
const STORE_MAGIC: &[u8; 6] = b"MCSU2\0";
const STORE_MAGIC_V1: &[u8; 6] = b"MCSU1\0";
const RECORD_KIND_BURN_NONCE: u8 = 0x01;
const RECORD_KIND_PIN_DIGEST: u8 = 0x02;
const RECORD_KIND_BIND_ISSUER: u8 = 0x03;
/// Refuse to load (or allocate for) a WAL larger than this; checked from metadata first.
pub const MAX_SINGLE_USE_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOCK_ATTEMPTS: u32 = 100;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(10);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Record {
    BurnNonce(NoncePoint33),
    PinDigest(WotsLeafKey, [u8; 32]),
    BindIssuer([u8; 33]),
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
}

/// Chain head of an empty (magic-only) v2 WAL.
fn genesis_chain() -> [u8; 32] {
    sha256_of(STORE_MAGIC)
}

/// `SHA256(prev_chain || seq_be || body)` where `body` is
/// `kind || key_len || key || digest`. Every frame commits to all frames
/// before it and to its own position, so excising, reordering, duplicating,
/// or splicing a frame breaks the chain of every later frame.
fn record_chain(prev_chain: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_chain);
    h.update(&seq.to_be_bytes());
    h.update(body);
    h.finalize()
}

/// One v2 frame: `seq_u64_be || kind || key_len || key || digest || chain(32B)`.
/// Returns the frame bytes and the new chain head.
fn encode_record(
    prev_chain: &[u8; 32],
    seq: u64,
    kind: u8,
    key: &[u8],
    digest: &[u8; 32],
) -> (Vec<u8>, [u8; 32]) {
    let mut body = Vec::with_capacity(2 + key.len() + 32);
    body.push(kind);
    body.push(key.len() as u8);
    body.extend_from_slice(key);
    body.extend_from_slice(digest);
    let chain = record_chain(prev_chain, seq, &body);
    let mut out = Vec::with_capacity(8 + body.len() + 32);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&chain);
    (out, chain)
}

/// Verify every frame. Any corrupt, truncated, duplicated, conflicting,
/// excised, or reordered record is an error: nothing in the WAL is ever
/// skipped or ignored. Returns the records and the final chain head.
fn parse_records_chained(bytes: &[u8]) -> Result<(Vec<Record>, [u8; 32]), WireError> {
    if bytes.len() >= STORE_MAGIC_V1.len() && &bytes[..STORE_MAGIC_V1.len()] == STORE_MAGIC_V1 {
        return Err(err(
            "SingleUseStore: unsupported v1 (unchained) WAL format; refusing to load \
             it (fail closed). There is no v1-to-v2 migration. Recreating the registry \
             empty resurrects every burn",
        ));
    }
    if bytes.len() < STORE_MAGIC.len() || &bytes[..STORE_MAGIC.len()] != STORE_MAGIC {
        return Err(err("SingleUseStore: bad or truncated magic header"));
    }
    let mut records = Vec::new();
    let mut burned: BTreeSet<NoncePoint33> = BTreeSet::new();
    let mut pins: BTreeMap<WotsLeafKey, [u8; 32]> = BTreeMap::new();
    let mut chain = genesis_chain();
    let mut off = STORE_MAGIC.len();
    while off < bytes.len() {
        if bytes.len() - off < 10 {
            return Err(err("SingleUseStore: truncated record header"));
        }
        let seq = u64::from_be_bytes(bytes[off..off + 8].try_into().expect("8-byte seq"));
        if seq != records.len() as u64 {
            return Err(err(format!(
                "SingleUseStore: record seq {} != expected {} (frame excised or reordered)",
                seq,
                records.len()
            )));
        }
        let kind = bytes[off + 8];
        let key_len = bytes[off + 9] as usize;
        let expected_key_len = match kind {
            RECORD_KIND_BURN_NONCE => NoncePoint33::ENCODED_LEN,
            RECORD_KIND_PIN_DIGEST => WotsLeafKey::ENCODED_LEN,
            RECORD_KIND_BIND_ISSUER => 33,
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
        let body_len = 2 + key_len + 32;
        let rec_len = 8 + body_len + 32;
        if bytes.len() - off < rec_len {
            return Err(err("SingleUseStore: truncated record"));
        }
        let body = &bytes[off + 8..off + 8 + body_len];
        let key = &bytes[off + 10..off + 10 + key_len];
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[off + 10 + key_len..off + 10 + key_len + 32]);
        let stored_chain = &bytes[off + 8 + body_len..off + rec_len];
        let expected_chain = record_chain(&chain, seq, body);
        if stored_chain != expected_chain {
            return Err(err(
                "SingleUseStore: record chain mismatch (corrupt, excised, or spliced frame)",
            ));
        }
        chain = expected_chain;
        match kind {
            RECORD_KIND_BIND_ISSUER => {
                if digest != [0u8; 32] {
                    return Err(err("SingleUseStore: bind record with non-zero digest"));
                }
                if !records.is_empty() {
                    return Err(err(
                        "SingleUseStore: issuer bind record is not first (corrupt)",
                    ));
                }
                if key[0] != 0x02 && key[0] != 0x03 {
                    return Err(err("SingleUseStore: bad issuer pubkey prefix (corrupt)"));
                }
                let mut pk = [0u8; 33];
                pk.copy_from_slice(key);
                records.push(Record::BindIssuer(pk));
            }
            RECORD_KIND_BURN_NONCE => {
                if digest != [0u8; 32] {
                    return Err(err("SingleUseStore: burn record with non-zero digest"));
                }
                let nonce = NoncePoint33::from_bytes(key)?;
                if !burned.insert(nonce) {
                    return Err(err("SingleUseStore: duplicate burn record (corrupt)"));
                }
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
    Ok((records, chain))
}

#[cfg(test)]
fn parse_records(bytes: &[u8]) -> Result<Vec<Record>, WireError> {
    parse_records_chained(bytes).map(|(records, _chain)| records)
}

fn io_err(context: &str, e: std::io::Error) -> WireError {
    err(format!("SingleUseStore {}: {}", context, e))
}

// ---------------------------------------------------------------------------
// O_NOFOLLOW: architecture-correct Linux/Android constants (no libc)
// ---------------------------------------------------------------------------
//
// Linux `O_NOFOLLOW` is **not** a single numeric value:
//   * asm-generic / x86 / x86_64 / riscv / s390 / mips / sparc / loongarch:
//     `0o400_000` (`0x20000`)
//   * aarch64 / arm / powerpc / powerpc64:
//     `0o100_000` (`0x8000`); on those arches `0o400_000` is `O_LARGEFILE`
//     (a silent no-op on 64-bit), which would disable symlink refusal.
// The workspace is `std`-only, so the flag is selected by `target_arch`
// rather than `libc::O_NOFOLLOW`.

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o100_000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0o400_000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0x0100;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))
))]
// Unknown Unix: no portable O_NOFOLLOW value without libc. Callers still
// refuse a followed symlink via `symlink_metadata` before open.
pub(crate) const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// `OpenOptions` that never follows a final-component symlink: `O_NOFOLLOW`
/// on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` (plus an explicit reparse-point
/// refusal after open) on Windows. Unknown Unix (`O_NOFOLLOW_FLAG == 0`)
/// fails closed instead of opening without symlink refusal.
fn open_options_no_follow() -> Result<OpenOptions, WireError> {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        if O_NOFOLLOW_FLAG == 0 {
            return Err(err(
                "SingleUseStore: O_NOFOLLOW is unavailable on this Unix target; \
                 refusing to open a store path that could follow a symlink (fail closed)",
            ));
        }
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    Ok(opts)
}

/// Refuse a store path whose final component is a symlink. Combined with
/// `O_NOFOLLOW` this closes the `lstat` → `open` TOCTOU on Unix.
fn refuse_symlink_store_path(path: &Path) -> Result<(), WireError> {
    #[cfg(unix)]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(err(format!(
                    "SingleUseStore: {} is a symlink; refusing to follow it",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err("lstat store path", e)),
        }
    }
    let _ = path;
    Ok(())
}

fn bound_issuer(records: &[Record]) -> Option<[u8; 33]> {
    match records.first() {
        Some(Record::BindIssuer(pk)) => Some(*pk),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Store-file identity: pinned (dev, ino), no-follow opens, parent-dir sync
// ---------------------------------------------------------------------------

/// Pinned filesystem identity of the store file: `(st_dev, st_ino)` on Unix,
/// `(volume_serial_number, file_index)` on Windows.
type DevIno = (u64, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev_ino: DevIno,
    nlink: u64,
    is_file: bool,
}

/// Refuse Windows device names (`NUL`, `CON`, `COM1`, ...): opening one as
/// the store would accept writes that persist nothing. No-op elsewhere,
/// where `/dev/*` paths are refused by the regular-file check instead.
fn refuse_windows_device_path(path: &Path) -> Result<(), WireError> {
    #[cfg(windows)]
    {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let stem = name.trim_end_matches(['.', ' ']);
            let stem = stem.split('.').next().unwrap_or(stem);
            if matches!(
                stem.to_ascii_uppercase().as_str(),
                "NUL"
                    | "CON"
                    | "PRN"
                    | "AUX"
                    | "CONIN$"
                    | "CONOUT$"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
            ) {
                return Err(err(format!(
                    "SingleUseStore: {} is a Windows device name, not a regular file",
                    path.display()
                )));
            }
        }
    }
    let _ = path;
    Ok(())
}

#[cfg(unix)]
fn file_id_from_metadata(meta: &std::fs::Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId {
        dev_ino: (meta.dev(), meta.ino()),
        nlink: meta.nlink(),
        is_file: meta.is_file(),
    }
}

#[cfg(unix)]
fn file_id_of_file(f: &File) -> Result<FileId, WireError> {
    Ok(file_id_from_metadata(
        &f.metadata().map_err(|e| io_err("fstat", e))?,
    ))
}

#[cfg(unix)]
fn file_id_of_path(path: &Path) -> Result<FileId, WireError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| io_err("lstat store path", e))?;
    if meta.file_type().is_symlink() {
        return Err(err(format!(
            "SingleUseStore: {} is a symlink; refusing to follow it",
            path.display()
        )));
    }
    Ok(file_id_from_metadata(&meta))
}

#[cfg(windows)]
#[repr(C)]
struct WinFileTime {
    lo: u32,
    hi: u32,
}

#[cfg(windows)]
#[repr(C)]
struct ByHandleFileInformation {
    attrs: u32,
    creation: WinFileTime,
    last_access: WinFileTime,
    last_write: WinFileTime,
    volume_serial: u32,
    size_hi: u32,
    size_lo: u32,
    links: u32,
    index_hi: u32,
    index_lo: u32,
}

#[cfg(windows)]
extern "system" {
    fn GetFileInformationByHandle(
        handle: *mut std::ffi::c_void,
        info: *mut ByHandleFileInformation,
    ) -> i32;
}

#[cfg(windows)]
fn file_id_of_file(f: &File) -> Result<FileId, WireError> {
    use std::os::windows::io::AsRawHandle;
    let mut info = ByHandleFileInformation {
        attrs: 0,
        creation: WinFileTime { lo: 0, hi: 0 },
        last_access: WinFileTime { lo: 0, hi: 0 },
        last_write: WinFileTime { lo: 0, hi: 0 },
        volume_serial: 0,
        size_hi: 0,
        size_lo: 0,
        links: 0,
        index_hi: 0,
        index_lo: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(io_err(
            "GetFileInformationByHandle (no Windows file identity; fail closed)",
            std::io::Error::last_os_error(),
        ));
    }
    if info.attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(err(
            "SingleUseStore: store path is a symlink/reparse point; refusing to follow it",
        ));
    }
    Ok(FileId {
        dev_ino: (
            info.volume_serial as u64,
            ((info.index_hi as u64) << 32) | info.index_lo as u64,
        ),
        nlink: info.links as u64,
        is_file: info.attrs & FILE_ATTRIBUTE_DIRECTORY == 0,
    })
}

#[cfg(windows)]
fn file_id_of_path(path: &Path) -> Result<FileId, WireError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| io_err("stat store path", e))?;
    if meta.file_type().is_symlink() {
        return Err(err(format!(
            "SingleUseStore: {} is a symlink; refusing to follow it",
            path.display()
        )));
    }
    let f = open_options_no_follow()?
        .read(true)
        .open(path)
        .map_err(|e| io_err("open store path for identity check", e))?;
    file_id_of_file(&f)
}

#[cfg(not(any(unix, windows)))]
fn file_id_of_file(_f: &File) -> Result<FileId, WireError> {
    Err(err(
        "SingleUseStore: no (dev, ino) file-identity primitive on this platform; \
         refusing to operate without inode pinning (fail closed)",
    ))
}

#[cfg(not(any(unix, windows)))]
fn file_id_of_path(_path: &Path) -> Result<FileId, WireError> {
    Err(err(
        "SingleUseStore: no (dev, ino) file-identity primitive on this platform; \
         refusing to operate without inode pinning (fail closed)",
    ))
}

/// Under (or just before taking) the OS lock, prove the opened file and the
/// store path still name one regular, singly-linked file, and — once pinned —
/// the exact inode this handle created or first verified. Any mismatch means
/// the path was renamed, replaced, or retargeted: fail closed.
fn verify_store_identity(
    path: &Path,
    f: &File,
    expected: Option<DevIno>,
) -> Result<DevIno, WireError> {
    let fid = file_id_of_file(f)?;
    if !fid.is_file {
        return Err(err(format!(
            "SingleUseStore: {} is not a regular file (FIFO/device/directory refused)",
            path.display()
        )));
    }
    if fid.nlink != 1 {
        return Err(err(format!(
            "SingleUseStore: {} has {} hard links (expected 1); refusing aliasable store",
            path.display(),
            fid.nlink
        )));
    }
    let pid = file_id_of_path(path)?;
    if !pid.is_file {
        return Err(err(format!(
            "SingleUseStore: {} is not a regular file (FIFO/device/directory refused)",
            path.display()
        )));
    }
    if pid.nlink != 1 {
        return Err(err(format!(
            "SingleUseStore: {} has {} hard links (expected 1); refusing aliasable store",
            path.display(),
            pid.nlink
        )));
    }
    if pid.dev_ino != fid.dev_ino {
        return Err(err(
            "SingleUseStore: store path no longer names the locked file \
             (inode detached by rename/symlink retarget; fail closed)",
        ));
    }
    if let Some(pin) = expected {
        if pin != fid.dev_ino {
            return Err(err(
                "SingleUseStore: store file (dev, ino) changed since this handle \
                 pinned it (snapshot copy or replaced file; fail closed)",
            ));
        }
    }
    Ok(fid.dev_ino)
}

/// Take the OS lock with bounded retries (shared by create and claim paths).
fn try_lock_retry(f: &File) -> Result<(), WireError> {
    for _ in 0..MAX_LOCK_ATTEMPTS {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(LOCK_RETRY_DELAY),
            Err(TryLockError::Error(e)) => return Err(io_err("lock", e)),
        }
    }
    Err(err(
        "SingleUseStore: store file locked by another process (fail closed)",
    ))
}

/// Sync the directory holding `path` so a newly created store's directory
/// entry is durable before create returns. Errors propagate (fail closed);
/// on Windows the directory is opened with `FILE_FLAG_BACKUP_SEMANTICS`
/// and write access, which is what `FlushFileBuffers` requires there.
fn sync_parent_dir(path: &Path) -> Result<(), WireError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let meta = std::fs::metadata(parent).map_err(|e| io_err("stat parent dir", e))?;
    if !meta.is_dir() {
        return Err(err(format!(
            "SingleUseStore: parent {} is not a directory; cannot sync it",
            parent.display()
        )));
    }
    #[cfg(unix)]
    {
        let dir = File::open(parent).map_err(|e| io_err("open parent dir for sync", e))?;
        dir.sync_all().map_err(|e| io_err("sync parent dir", e))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)
            .map_err(|e| io_err("open parent dir for sync", e))?;
        dir.sync_all().map_err(|e| io_err("sync parent dir", e))?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = parent;
        Err(err(
            "SingleUseStore: no directory-sync primitive on this platform; \
             refusing to create a store whose directory entry is not durable (fail closed)",
        ))
    }
}

/// What this handle last verified: length + sha256 of that prefix, the
/// pinned `(dev, ino)`, and the WAL chain head. A store file that shrinks,
/// whose verified prefix changes (deleted and recreated empty, swapped), or
/// whose inode changes under this handle no longer matches and every claim
/// fails closed instead of resurrecting burned state — even when a swapped-in
/// copy has byte-identical length and prefix hash.
#[derive(Clone, Copy)]
struct Seen {
    len: usize,
    prefix_hash: [u8; 32],
    dev_ino: Option<DevIno>,
    chain: [u8; 32],
}

/// Append-only single-use WAL at `<path>`, serialized across processes by an
/// OS-level lock (`File::try_lock`) on the store file itself — never a
/// path-named `.lock` file, so a stale lockfile cannot block claims. Symlink
/// and hard-link aliases are refused rather than followed/shared, and the
/// pinned `(dev, ino)` is re-verified under the lock on every claim, so two
/// names or a replaced path cannot take two different locks. The handle keeps
/// the open file descriptor so unlink+recreate cannot reuse the pinned inode
/// number under a live signer.
pub struct SingleUseStore {
    path: PathBuf,
    issuer: Option<[u8; 33]>,
    seen: Mutex<Seen>,
    file: Mutex<File>,
}

/// Holds the in-process mutex and the OS lock on the pinned store fd.
/// Dropping the guard releases the OS lock but leaves the fd open.
struct StoreLock<'a> {
    guard: std::sync::MutexGuard<'a, File>,
}

impl Drop for StoreLock<'_> {
    fn drop(&mut self) {
        let _ = self.guard.unlock();
    }
}

impl StoreLock<'_> {
    fn file_mut(&mut self) -> &mut File {
        &mut *self.guard
    }
}

/// Test-only pause after `create_inner` takes the OS lock, so a child
/// process can prove the lock is held before the magic/bind write.
#[cfg(test)]
mod create_lock_probe {
    use std::sync::{Condvar, Mutex};

    pub struct Probe {
        pub armed: bool,
        pub reached: bool,
        pub release: bool,
        pub path: Option<std::path::PathBuf>,
    }

    pub static GATE: Mutex<Probe> = Mutex::new(Probe {
        armed: false,
        reached: false,
        release: false,
        path: None,
    });
    pub static CV: Condvar = Condvar::new();

    pub fn after_lock(path: &std::path::Path) {
        let mut g = GATE.lock().unwrap_or_else(|e| e.into_inner());
        if !g.armed || g.path.as_deref() != Some(path) {
            return;
        }
        g.reached = true;
        CV.notify_all();
        while !g.release {
            g = CV.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

impl SingleUseStore {
    /// One registry per issuer key: the canonical path for `issuer_pubkey` under `dir`.
    /// Derived from the issuer pubkey only — never from a nonce file's path, so copying
    /// a nonce file cannot steer signing at a fresh, empty registry.
    pub fn issuer_registry_path(dir: impl AsRef<Path>, issuer_pubkey: &[u8; 33]) -> PathBuf {
        dir.as_ref()
            .join(format!("nonce-registry-{}.wal", hex::encode(issuer_pubkey)))
    }

    /// Canonical WOTS+ leaf registry path for `pq_root` under `dir`. Derived from the
    /// root only — never from a seed file's name — so a copied/renamed seed file in
    /// the same directory resolves to the same registry and cannot resurrect a
    /// spent leaf (#482 SR-2).
    pub fn wots_leaf_registry_path(dir: impl AsRef<Path>, pq_root: &[u8; 32]) -> PathBuf {
        dir.as_ref()
            .join(format!("wots-leaf-registry-{}.wal", hex::encode(pq_root)))
    }

    /// Encode a WOTS+ Merkle root as a 33-byte store binding identity
    /// (`0x02 || root`), stored in the same bind record as an issuer pubkey.
    pub fn pq_root_binding(pq_root: &[u8; 32]) -> [u8; 33] {
        let mut id = [0u8; 33];
        id[0] = 0x02;
        id[1..].copy_from_slice(pq_root);
        id
    }

    /// Explicitly create a new leaf registry bound to `pq_root`. Refuses if it exists.
    pub fn create_for_pq_root(
        path: impl AsRef<Path>,
        pq_root: [u8; 32],
    ) -> Result<Self, WireError> {
        Self::create_for_issuer(path, Self::pq_root_binding(&pq_root))
    }

    /// Open an existing leaf registry that must be bound to `pq_root`. A missing
    /// registry is an error (never recreated empty); an unbound or differently
    /// bound registry is refused.
    pub fn open_for_pq_root(path: impl AsRef<Path>, pq_root: [u8; 32]) -> Result<Self, WireError> {
        let store = Self::open(path)?;
        match store.issuer {
            Some(pk) if pk == Self::pq_root_binding(&pq_root) => Ok(store),
            Some(_) => Err(err(
                "SingleUseStore: leaf registry is bound to a different PQ root",
            )),
            None => Err(err(
                "SingleUseStore: leaf registry is not bound to any PQ root",
            )),
        }
    }

    /// Explicitly create a new, empty store. Refuses if the file already exists.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, WireError> {
        Self::create_inner(path.as_ref(), None)
    }

    /// Explicitly create a new store bound to one issuer pubkey. The bind record is
    /// the first frame; `open_for_issuer` refuses any other issuer thereafter.
    pub fn create_for_issuer(
        path: impl AsRef<Path>,
        issuer_pubkey: [u8; 33],
    ) -> Result<Self, WireError> {
        if issuer_pubkey[0] != 0x02 && issuer_pubkey[0] != 0x03 {
            return Err(err(
                "SingleUseStore: issuer pubkey prefix must be 0x02/0x03",
            ));
        }
        Self::create_inner(path.as_ref(), Some(issuer_pubkey))
    }

    fn create_inner(path: &Path, issuer: Option<[u8; 33]>) -> Result<Self, WireError> {
        refuse_windows_device_path(path)?;
        let mut bytes = STORE_MAGIC.to_vec();
        let mut chain = genesis_chain();
        if let Some(pk) = issuer {
            let (frame, new_chain) =
                encode_record(&chain, 0, RECORD_KIND_BIND_ISSUER, &pk, &[0u8; 32]);
            bytes.extend_from_slice(&frame);
            chain = new_chain;
        }
        refuse_symlink_store_path(path)?;
        let mut opts = open_options_no_follow()?;
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path).map_err(|e| io_err("create", e))?;
        // Pin the fresh inode, then hold the OS lock across the whole
        // initialise-then-sync sequence so no other process can open the
        // half-created file, observe it unbound, or append ahead of the
        // bind record. The parent directory is synced while the lock is
        // held so the directory entry itself is durable before Ok.
        let fresh = file_id_of_file(&f)?;
        if !fresh.is_file || fresh.nlink != 1 {
            return Err(err(format!(
                "SingleUseStore: newly created {} is not a regular singly-linked file",
                path.display()
            )));
        }
        try_lock_retry(&f)?;
        #[cfg(test)]
        create_lock_probe::after_lock(path);
        let pin = verify_store_identity(path, &f, Some(fresh.dev_ino))?;
        f.write_all(&bytes).map_err(|e| io_err("init", e))?;
        f.sync_all().map_err(|e| io_err("init sync", e))?;
        sync_parent_dir(path)?;
        verify_store_identity(path, &f, Some(pin))?;
        f.unlock().map_err(|e| io_err("unlock after create", e))?;
        Ok(Self {
            path: path.to_path_buf(),
            issuer,
            seen: Mutex::new(Seen {
                len: bytes.len(),
                prefix_hash: sha256_of(&bytes),
                dev_ino: Some(pin),
                chain,
            }),
            file: Mutex::new(f),
        })
    }

    /// Open an **existing** store and fully verify it. A missing store is an error:
    /// it is never recreated empty here, because an empty registry resurrects every
    /// burned nonce (two signatures under one `k` leak the issuer key). Creation
    /// requires the explicit [`Self::create`] / [`Self::create_for_issuer`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WireError> {
        let path = path.as_ref();
        refuse_windows_device_path(path)?;
        refuse_symlink_store_path(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(err(format!(
                    "SingleUseStore: {} is a symlink; refusing to follow it",
                    path.display()
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(err(format!(
                    "SingleUseStore: {} is not a regular file \
                     (FIFO/device/directory refused)",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(err(format!(
                    "SingleUseStore: registry {} is missing; refusing to recreate it \
                     empty (explicit create required)",
                    path.display()
                )));
            }
            Err(e) => return Err(io_err("stat store path", e)),
        }
        let f = open_options_no_follow()?
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    err(format!(
                        "SingleUseStore: registry {} is missing; refusing to recreate it \
                         empty (explicit create required)",
                        path.display()
                    ))
                } else {
                    io_err("open", e)
                }
            })?;
        try_lock_retry(&f)?;
        let pin = verify_store_identity(path, &f, None)?;
        let store = Self {
            path: path.to_path_buf(),
            issuer: None,
            seen: Mutex::new(Seen {
                len: 0,
                prefix_hash: sha256_of(&[]),
                dev_ino: Some(pin),
                chain: genesis_chain(),
            }),
            file: Mutex::new(f),
        };
        // The fd is already OS-locked above. Do not call `lock_pinned_file`
        // here: Windows `LockFileEx` refuses a second exclusive lock on the
        // same handle, which made a later `open` fail closed as "locked by
        // another process" even after the creating process had exited.
        let records = {
            let mut guard = store
                .file
                .lock()
                .map_err(|_| err("SingleUseStore: file mutex poisoned"))?;
            let read = store.read_and_verify_locked(&mut guard);
            let _ = guard.unlock();
            let (records, _bytes, _chain) = read?;
            records
        };
        Ok(Self {
            issuer: bound_issuer(&records),
            ..store
        })
    }

    /// Open an existing store that must be bound to `issuer_pubkey`. An unbound store,
    /// or one bound to a different issuer, is refused.
    pub fn open_for_issuer(
        path: impl AsRef<Path>,
        issuer_pubkey: [u8; 33],
    ) -> Result<Self, WireError> {
        let store = Self::open(path)?;
        match store.issuer {
            Some(pk) if pk == issuer_pubkey => Ok(store),
            Some(_) => Err(err(
                "SingleUseStore: registry is bound to a different issuer key",
            )),
            None => Err(err(
                "SingleUseStore: registry is not bound to any issuer key",
            )),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn issuer(&self) -> Option<[u8; 33]> {
        self.issuer
    }

    fn expected_dev_ino(&self) -> Result<Option<DevIno>, WireError> {
        Ok(self
            .seen
            .lock()
            .map_err(|_| err("SingleUseStore: seen poisoned"))?
            .dev_ino)
    }

    /// Lock the **pinned** store fd retained since create/open. The path is
    /// never re-opened here: re-opening would drop the original inode and
    /// let Unix reuse `(st_dev, st_ino)` after unlink+recreate. After the
    /// OS lock is taken, the path must still name this fd's inode.
    /// `#997` `refuse_symlink_store_path` still runs so a retargeted alias
    /// cannot be followed even though the original fd stays open.
    fn lock_pinned_file(&self) -> Result<StoreLock<'_>, WireError> {
        refuse_windows_device_path(&self.path)?;
        refuse_symlink_store_path(&self.path)?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(err(format!(
                    "SingleUseStore: {} is a symlink; refusing to follow it",
                    self.path.display()
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(err(format!(
                    "SingleUseStore: {} is not a regular file \
                     (FIFO/device/directory refused)",
                    self.path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(err(format!(
                    "SingleUseStore: registry {} is missing; refusing to recreate it \
                     empty (explicit create required)",
                    self.path.display()
                )));
            }
            Err(e) => return Err(io_err("stat store path", e)),
        }
        let guard = self
            .file
            .lock()
            .map_err(|_| err("SingleUseStore: file mutex poisoned"))?;
        try_lock_retry(&guard)?;
        if let Err(e) = verify_store_identity(&self.path, &guard, self.expected_dev_ino()?) {
            let _ = guard.unlock();
            return Err(e);
        }
        Ok(StoreLock { guard })
    }

    /// Read + verify under the held OS lock, and check the file still extends what
    /// this handle last verified. Updates `seen` to the full verified contents.
    /// Identity is re-verified here (not only in `lock_pinned_file`) so the
    /// bytes read are proven to come from the pinned inode named by the path.
    fn read_and_verify_locked(
        &self,
        f: &mut File,
    ) -> Result<(Vec<Record>, Vec<u8>, [u8; 32]), WireError> {
        let actual = verify_store_identity(&self.path, f, self.expected_dev_ino()?)?;
        let meta = f.metadata().map_err(|e| io_err("stat", e))?;
        if meta.len() > MAX_SINGLE_USE_STORE_BYTES {
            return Err(err(format!(
                "SingleUseStore: {} bytes exceeds cap {}",
                meta.len(),
                MAX_SINGLE_USE_STORE_BYTES
            )));
        }
        f.seek(SeekFrom::Start(0)).map_err(|e| io_err("seek", e))?;
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
        Read::by_ref(f)
            .take(MAX_SINGLE_USE_STORE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_err("read", e))?;
        if bytes.len() as u64 > MAX_SINGLE_USE_STORE_BYTES {
            return Err(err(format!(
                "SingleUseStore: read exceeded cap {} bytes",
                MAX_SINGLE_USE_STORE_BYTES
            )));
        }
        if bytes.len() as u64 != meta.len() {
            return Err(err(
                "SingleUseStore: store size changed while reading under lock (fail closed)",
            ));
        }
        let (records, chain) = parse_records_chained(&bytes)?;
        if self.issuer.is_some() && bound_issuer(&records) != self.issuer {
            return Err(err(
                "SingleUseStore: registry issuer binding changed (fail closed)",
            ));
        }
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| err("SingleUseStore: seen poisoned"))?;
        if let Some(pin) = seen.dev_ino {
            if pin != actual {
                return Err(err(
                    "SingleUseStore: store file (dev, ino) changed since this handle \
                     pinned it (snapshot copy or replaced file; fail closed)",
                ));
            }
        }
        if seen.len > 0 {
            if bytes.len() < seen.len || sha256_of(&bytes[..seen.len]) != seen.prefix_hash {
                return Err(err(
                    "SingleUseStore: registry shrank or was replaced since this handle \
                     verified it (fail closed)",
                ));
            }
            if bytes.len() == seen.len && chain != seen.chain {
                return Err(err(
                    "SingleUseStore: registry chain head changed at unchanged length \
                     since this handle verified it (fail closed)",
                ));
            }
        }
        *seen = Seen {
            len: bytes.len(),
            prefix_hash: sha256_of(&bytes),
            dev_ino: Some(actual),
            chain,
        };
        Ok((records, bytes, chain))
    }

    fn append_and_sync_locked(
        &self,
        f: &mut File,
        prior: &[u8],
        frame: &[u8],
        new_chain: [u8; 32],
    ) -> Result<(), WireError> {
        // Identity is checked before the write (so the frame lands on the
        // pinned inode named by the path) and again after the sync (so a
        // path detached mid-claim reports an error and the caller never
        // signs, even though the burn is durably — and safely — recorded
        // on the detached inode).
        let expected = self.expected_dev_ino()?;
        verify_store_identity(&self.path, f, expected)?;
        let end = f
            .seek(SeekFrom::End(0))
            .map_err(|e| io_err("append seek", e))?;
        if end as usize != prior.len() {
            return Err(err(
                "SingleUseStore: store size changed between verify and append (fail closed)",
            ));
        }
        f.write_all(frame).map_err(|e| io_err("append write", e))?;
        f.sync_all().map_err(|e| io_err("append sync", e))?;
        let actual = verify_store_identity(&self.path, f, expected)?;
        let mut h = Sha256::new();
        h.update(prior);
        h.update(frame);
        let prefix_hash = h.finalize();
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| err("SingleUseStore: seen poisoned"))?;
        *seen = Seen {
            len: prior.len() + frame.len(),
            prefix_hash,
            dev_ino: Some(actual),
            chain: new_chain,
        };
        Ok(())
    }

    /// Burn `nonce` forever (x-coordinate identity: `R` and `-R` are one burn).
    /// Returns `Ok(())` only after the burn record is appended and synced under the
    /// OS lock; a nonce already present (by any handle, path alias, or process) refuses.
    pub fn claim_burn_once(&self, nonce: NoncePoint33) -> Result<(), WireError> {
        let mut locked = self.lock_pinned_file()?;
        let (records, bytes, chain) = self.read_and_verify_locked(locked.file_mut())?;
        if records
            .iter()
            .any(|r| matches!(r, Record::BurnNonce(n) if *n == nonce))
        {
            return Err(err("SingleUseStore: nonce point already burned"));
        }
        let (frame, new_chain) = encode_record(
            &chain,
            records.len() as u64,
            RECORD_KIND_BURN_NONCE,
            nonce.as_bytes(),
            &[0u8; 32],
        );
        self.append_and_sync_locked(locked.file_mut(), &bytes, &frame, new_chain)
    }

    /// Non-mutating pre-check for [`Self::claim_pin_digest`]: verifies the WAL
    /// under the OS lock and returns `Ok(())` only if `leaf` is unpinned or
    /// already pinned to `digest`. Appends nothing, so a multi-store caller
    /// can validate every store before pinning any of them. This is not a
    /// reservation: a racing claim can still land between the check and a
    /// later `claim_pin_digest`, which then fails closed as usual.
    pub fn check_pin_digest(&self, leaf: WotsLeafKey, digest: [u8; 32]) -> Result<(), WireError> {
        if let Some(bound) = self.issuer {
            if bound != Self::pq_root_binding(&leaf.pq_root) {
                return Err(err(
                    "SingleUseStore: leaf registry is bound to a different PQ root",
                ));
            }
        }
        let mut locked = self.lock_pinned_file()?;
        let (records, _bytes, _chain) = self.read_and_verify_locked(locked.file_mut())?;
        for r in &records {
            if let Record::PinDigest(k, d) = r {
                if *k == leaf && *d != digest {
                    return Err(err(
                        "SingleUseStore: WOTS leaf already pinned to a different digest",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Pin `leaf` to `digest`. Idempotent if `(leaf, digest)` is already recorded;
    /// refuses if `leaf` is pinned to any other digest. Synced under the lock before `Ok`.
    pub fn claim_pin_digest(&self, leaf: WotsLeafKey, digest: [u8; 32]) -> Result<(), WireError> {
        // A bound store may only pin leaves of the PQ root it is bound to; pinning
        // another key's leaf into this registry would leave that leaf spendable
        // through its own registry (#932 B-4). Unbound stores stay generic here;
        // guarded signing APIs additionally require a bound store.
        if let Some(bound) = self.issuer {
            if bound != Self::pq_root_binding(&leaf.pq_root) {
                return Err(err(
                    "SingleUseStore: leaf registry is bound to a different PQ root",
                ));
            }
        }
        let mut locked = self.lock_pinned_file()?;
        let (records, bytes, chain) = self.read_and_verify_locked(locked.file_mut())?;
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
        let (frame, new_chain) = encode_record(
            &chain,
            records.len() as u64,
            RECORD_KIND_PIN_DIGEST,
            &leaf.to_bytes(),
            &digest,
        );
        self.append_and_sync_locked(locked.file_mut(), &bytes, &frame, new_chain)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn parse_records_scales_linearithmically_and_rejects_duplicates() {
        // 5,000 unique burn records would take ~12.5M comparisons with Vec::contains;
        // BTreeSet parses and deduplicates them in a few milliseconds.
        let mut wal = STORE_MAGIC.to_vec();
        let mut chain = genesis_chain();
        for i in 1u32..=5_000 {
            let mut pt = [0u8; 33];
            pt[0] = 0x02;
            pt[1..5].copy_from_slice(&i.to_be_bytes());
            let (frame, new_chain) = encode_record(
                &chain,
                (i - 1) as u64,
                RECORD_KIND_BURN_NONCE,
                &pt,
                &[0u8; 32],
            );
            wal.extend_from_slice(&frame);
            chain = new_chain;
        }
        let parsed = parse_records(&wal).expect("5,000 unique burn records must parse cleanly");
        assert_eq!(parsed.len(), 5_000);

        // Appending a duplicate of record #1 with opposite compressed prefix (0x03 = -R)
        // must fail closed as a corrupt duplicate burn.
        let mut dup = [0u8; 33];
        dup[0] = 0x03;
        dup[1..5].copy_from_slice(&1u32.to_be_bytes());
        let (frame, _chain) =
            encode_record(&chain, 5_000, RECORD_KIND_BURN_NONCE, &dup, &[0u8; 32]);
        wal.extend_from_slice(&frame);
        assert!(parse_records(&wal).is_err());
    }

    #[test]
    fn create_sets_private_permissions_and_streams_append_hash() {
        let path = std::env::temp_dir().join(format!(
            "mc_single_use_audit_{}_{}.wal",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = SingleUseStore::create(&path).expect("create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "SingleUseStore WAL must be created with 0600 permissions"
            );
        }
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x42;
        let nonce = NoncePoint33::from_array(pt).unwrap();
        store.claim_burn_once(nonce).expect("first burn");
        assert!(
            store.claim_burn_once(nonce).is_err(),
            "second burn must fail"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gate1_sync_parent_dir_propagates_errors_and_syncs_real_dir() {
        // A parent "directory" that is a regular file must surface an
        // error (create_inner fails closed on it), never a silent skip.
        let dir =
            std::env::temp_dir().join(format!("mc_single_use_dirsync_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let not_a_dir = dir.join("plain-file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        assert!(sync_parent_dir(&not_a_dir.join("store.wal")).is_err());
        assert!(sync_parent_dir(&dir.join("store.wal")).is_ok());
        let _ = std::fs::remove_file(&not_a_dir);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn gate1_middle_frame_excision_breaks_the_chain() {
        let mut wal = STORE_MAGIC.to_vec();
        let mut chain = genesis_chain();
        let mut frames = Vec::new();
        for i in 0u64..3 {
            let mut pt = [0u8; 33];
            pt[0] = 0x02;
            pt[32] = 0x30 + i as u8;
            let (frame, new_chain) =
                encode_record(&chain, i, RECORD_KIND_BURN_NONCE, &pt, &[0u8; 32]);
            frames.push(frame.clone());
            wal.extend_from_slice(&frame);
            chain = new_chain;
        }
        assert_eq!(parse_records(&wal).unwrap().len(), 3);
        // Excising the middle frame left the other two frames' independent
        // v1 tags valid; under the v2 chain the splice must refuse to parse.
        let mut excised = STORE_MAGIC.to_vec();
        excised.extend_from_slice(&frames[0]);
        excised.extend_from_slice(&frames[2]);
        assert!(parse_records(&excised).is_err());
        // A v1-magic WAL is refused outright, never loaded as empty state.
        assert!(parse_records(STORE_MAGIC_V1).is_err());
    }

    #[test]
    fn snapshot_digest_bitflip_is_refused() {
        let mut set = WotsLeafPinSet::new();
        let key = WotsLeafKey {
            pq_root: [0x11; 32],
            leaf_index: 3,
        };
        set.pin_or_verify(key, [0x22; 32]).unwrap();
        let mut bytes = set.to_snapshot_bytes();
        assert_eq!(WotsLeafPinSet::from_snapshot_bytes(&bytes).unwrap(), set);
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        assert!(
            WotsLeafPinSet::from_snapshot_bytes(&bytes).is_err(),
            "a same-length digest bitflip must not load as a poisoned pin"
        );
    }

    fn audit_temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mc_single_use_{}_{}_{}.wal",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn linux_o_nofollow_matches_architecture_fcntl_constant() {
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ))]
        {
            assert_eq!(
                O_NOFOLLOW_FLAG, 0o100_000,
                "ARM/PPC Linux O_NOFOLLOW is 0o100_000; 0o400_000 is O_LARGEFILE"
            );
            assert_ne!(
                O_NOFOLLOW_FLAG, 0o400_000,
                "must never reuse the x86_64 O_NOFOLLOW / ARM O_LARGEFILE bit"
            );
        }
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            ))
        ))]
        {
            assert_eq!(
                O_NOFOLLOW_FLAG, 0o400_000,
                "asm-generic / x86_64 Linux O_NOFOLLOW is 0o400_000"
            );
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            assert_eq!(O_NOFOLLOW_FLAG, 0x0100);
        }
        #[cfg(unix)]
        {
            // Known Unix targets we ship must not silently drop the flag.
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            assert_ne!(O_NOFOLLOW_FLAG, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_open_options_refuse_a_symlink_without_the_lstat_precheck() {
        // Directly exercises the open flags. `file_id_of_path` also refuses
        // symlinks via lstat, so a public `open(symlink)` test still passes
        // if O_NOFOLLOW is deleted. This test fails if the flag is 0.
        let target = audit_temp_path("nofollow-target");
        let link = audit_temp_path("nofollow-link");
        std::fs::write(&target, b"store").unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let opened = open_options_no_follow().unwrap().read(true).open(&link);
        assert!(
            opened.is_err(),
            "O_NOFOLLOW open of a symlink must fail; following it would hide a retarget"
        );
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    #[cfg(unix)]
    #[test]
    fn live_handle_refuses_rename_replace_even_though_held_fd_keeps_its_inode() {
        // With the fd retained, pin == fid after the path is renamed onto a
        // new inode. Only `pid.dev_ino != fid.dev_ino` catches the swap.
        // Deleting that check lets the live handle keep signing on the
        // renamed-away inode while the path names a snapshot.
        use std::os::unix::fs::MetadataExt;
        let path = audit_temp_path("pid-fid");
        let store = SingleUseStore::create(&path).unwrap();
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x91;
        let burned = NoncePoint33::from_array(pt).unwrap();
        store.claim_burn_once(burned).unwrap();
        let snapshot = std::fs::read(&path).unwrap();
        let held_ino = std::fs::metadata(&path).unwrap().ino();
        let renamed = audit_temp_path("pid-fid-renamed");
        let sibling = audit_temp_path("pid-fid-sib");
        std::fs::write(&sibling, &snapshot).unwrap();
        // Rename, do not unlink: the held inode keeps nlink == 1, so only
        // the path-vs-fd identity check can refuse the replacement.
        std::fs::rename(&path, &renamed).unwrap();
        std::fs::rename(&sibling, &path).unwrap();
        let path_ino = std::fs::metadata(&path).unwrap().ino();
        assert_ne!(held_ino, path_ino, "replacement must land on a new inode");
        let mut fresh = [0u8; 33];
        fresh[0] = 0x02;
        fresh[32] = 0x92;
        assert!(
            store
                .claim_burn_once(NoncePoint33::from_array(fresh).unwrap())
                .is_err(),
            "claim after path/inode detachment must fail closed"
        );
        assert_eq!(std::fs::read(&path).unwrap(), snapshot);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&renamed);
    }

    #[cfg(unix)]
    #[test]
    fn live_handle_refuses_unlink_recreate_snapshot_rollback_including_inode_reuse() {
        // Dropping the pinned fd lets ext4/tmpfs reuse (st_dev, st_ino).
        // Recreating a pre-burn snapshot at the same inode number would
        // then pass a numeric identity check and resurrect the nonce.
        use std::os::unix::fs::MetadataExt;
        let path = audit_temp_path("ino-reuse");
        let store = SingleUseStore::create(&path).unwrap();
        let rollback = std::fs::read(&path).unwrap();
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x93;
        let burned = NoncePoint33::from_array(pt).unwrap();
        store.claim_burn_once(burned).unwrap();
        // Prefix-identical replacement of the *current* bytes: Seen cannot
        // catch this (same length and hash). Only the retained fd + nlink /
        // path-identity checks refuse it when the inode number is reused.
        let current = std::fs::read(&path).unwrap();
        let ino_before = {
            let meta = store.file.lock().unwrap().metadata().unwrap();
            meta.ino()
        };
        let mut reused = false;
        for _ in 0..512 {
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, &current).unwrap();
            if std::fs::metadata(&path).unwrap().ino() == ino_before {
                reused = true;
                break;
            }
        }
        let mut fresh_after_reuse = [0u8; 33];
        fresh_after_reuse[0] = 0x02;
        fresh_after_reuse[32] = 0x9a;
        // Holding the pinned fd prevents inode reuse; dropping it would allow
        // reuse and is exactly the B-2 bypass this assertion catches.
        let _ = reused;
        assert!(
            store
                .claim_burn_once(NoncePoint33::from_array(fresh_after_reuse).unwrap())
                .is_err(),
            "live handle must refuse a prefix-identical replacement (inode reused={reused})"
        );
        // Older, shorter snapshot rollback must also stay refused.
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, &rollback).unwrap();
        assert!(
            store.claim_burn_once(burned).is_err(),
            "live handle must refuse a snapshot rollback (inode reused={reused})"
        );
        let mut fresh = [0u8; 33];
        fresh[0] = 0x02;
        fresh[32] = 0x94;
        assert!(store
            .claim_burn_once(NoncePoint33::from_array(fresh).unwrap())
            .is_err());
        let _ = reused;
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn create_inner_holds_the_os_lock_across_initial_write() {
        // flock is per-process, so the probe must run in a child. If
        // try_lock_retry is removed from create_inner, the child can lock
        // the half-created file and this test fails.
        let path = audit_temp_path("create-lock");
        {
            let mut g = create_lock_probe::GATE.lock().unwrap();
            g.armed = true;
            g.reached = false;
            g.release = false;
            g.path = Some(path.clone());
        }
        let creator_path = path.clone();
        let creator = std::thread::spawn(move || SingleUseStore::create(&creator_path));
        {
            let mut g = create_lock_probe::GATE.lock().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !g.reached {
                let now = std::time::Instant::now();
                if now >= deadline {
                    g.release = true;
                    g.armed = false;
                    g.path = None;
                    create_lock_probe::CV.notify_all();
                    panic!("create_inner never reached the post-lock probe");
                }
                let (gg, _) = create_lock_probe::CV
                    .wait_timeout(g, deadline.saturating_duration_since(now))
                    .unwrap();
                g = gg;
            }
        }
        let probe_py = audit_temp_path("create-lock-probe").with_extension("py");
        std::fs::write(
            &probe_py,
            "import fcntl, os, sys\n\
             fd = os.open(sys.argv[1], os.O_RDWR)\n\
             try:\n\
             \x20   fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n\
             except BlockingIOError:\n\
             \x20   sys.exit(2)\n\
             sys.exit(0)\n",
        )
        .unwrap();
        let probe = std::process::Command::new("python3")
            .arg(&probe_py)
            .arg(path.to_str().unwrap())
            .status()
            .expect("python3 flock probe");
        let _ = std::fs::remove_file(&probe_py);
        {
            let mut g = create_lock_probe::GATE.lock().unwrap();
            g.release = true;
            g.armed = false;
            g.path = None;
            create_lock_probe::CV.notify_all();
        }
        let created = creator.join().unwrap();
        assert_eq!(
            probe.code(),
            Some(2),
            "another process must not lock the store while create_inner holds flock"
        );
        created.expect("create must finish after the probe releases the hook");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn create_fails_closed_when_parent_directory_cannot_be_synced() {
        // Directory write+execute without read lets create_new succeed but
        // makes File::open(parent) for fsync fail. Deleting sync_parent_dir
        // from create_inner makes create return Ok and this test fail.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "mc_single_use_nosync_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let path = dir.join("store.wal");
        let created = SingleUseStore::create(&path);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
        assert!(
            created.is_err(),
            "create must fail closed when the parent directory cannot be synced"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_and_claim_refuse_symlink_store_path() {
        let dir = std::env::temp_dir();
        let stamp = format!(
            "{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let real = dir.join(format!("mc_single_use_real_{stamp}.wal"));
        let link = dir.join(format!("mc_single_use_link_{stamp}.wal"));
        let _ = std::fs::remove_file(&real);
        let _ = std::fs::remove_file(&link);

        let store = SingleUseStore::create(&real).expect("create real store");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        assert!(
            SingleUseStore::open(&link).is_err(),
            "open must refuse a symlink path"
        );

        // Retarget the live handle's path onto a symlink after create: the next
        // claim must refuse rather than follow, even though the pinned fd stays open.
        std::fs::rename(&real, dir.join(format!("mc_single_use_moved_{stamp}.wal"))).unwrap();
        std::os::unix::fs::symlink(dir.join(format!("mc_single_use_moved_{stamp}.wal")), &real)
            .unwrap();
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x43;
        let nonce = NoncePoint33::from_array(pt).unwrap();
        assert!(
            store.claim_burn_once(nonce).is_err(),
            "claim must refuse a store path that became a symlink"
        );

        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&real);
        let _ = std::fs::remove_file(dir.join(format!("mc_single_use_moved_{stamp}.wal")));
    }

    #[test]
    fn open_after_create_does_not_relock_the_same_handle() {
        // Windows LockFileEx refuses a second exclusive lock on one handle.
        // `open` must verify under the lock it already took, then a later
        // process (or this one, after drop) must be able to open and lock.
        let path = audit_temp_path("relock");
        let store = SingleUseStore::create(&path).expect("create");
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x51;
        let nonce = NoncePoint33::from_array(pt).unwrap();
        store.claim_burn_once(nonce).expect("burn");
        drop(store);
        let reopened = SingleUseStore::open(&path).expect("open after create must lock once");
        assert!(reopened.claim_burn_once(nonce).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(windows)]
    #[test]
    fn windows_retained_fd_allows_replacement_and_refuses_the_live_handle() {
        // Rust opens with FILE_SHARE_DELETE, so a retained fd must not pin
        // the directory entry. After the path is replaced, the live handle
        // must fail closed instead of signing against the new file.
        let path = audit_temp_path("win-replace");
        let store = SingleUseStore::create(&path).expect("create");
        let snapshot = std::fs::read(&path).expect("snapshot");
        let moved = audit_temp_path("win-replace-moved");
        std::fs::rename(&path, &moved).expect("rename open store");
        std::fs::write(&path, &snapshot).expect("replacement");
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x52;
        let nonce = NoncePoint33::from_array(pt).unwrap();
        assert!(
            store.claim_burn_once(nonce).is_err(),
            "live handle must refuse a replaced store path"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&moved);
    }
}
