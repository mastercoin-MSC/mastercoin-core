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

const STORE_MAGIC: &[u8; 6] = b"MCSU1\0";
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
    let mut burned: BTreeSet<NoncePoint33> = BTreeSet::new();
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
    Ok(records)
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

/// `OpenOptions` that never follows a final-component symlink on Unix.
fn open_options_no_follow() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    opts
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

/// What this handle last verified: length + sha256 of that prefix. A store file that
/// shrinks, or whose verified prefix changes (deleted and recreated empty, swapped),
/// no longer matches and every claim fails closed instead of resurrecting burned state.
#[derive(Clone, Copy)]
struct Seen {
    len: usize,
    prefix_hash: [u8; 32],
}

/// Append-only single-use WAL at `<path>`, serialized across processes and across
/// symlink/hard-link aliases by an OS-level lock (`File::try_lock`) on the store file
/// itself — never a path-named `.lock` file, so a stale lockfile cannot block claims
/// and two names for one file cannot take two different locks.
pub struct SingleUseStore {
    path: PathBuf,
    issuer: Option<[u8; 33]>,
    seen: Mutex<Seen>,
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
    pub fn open_for_pq_root(
        path: impl AsRef<Path>,
        pq_root: [u8; 32],
    ) -> Result<Self, WireError> {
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
        let mut bytes = STORE_MAGIC.to_vec();
        if let Some(pk) = issuer {
            bytes.extend_from_slice(&encode_record(RECORD_KIND_BIND_ISSUER, &pk, &[0u8; 32]));
        }
        refuse_symlink_store_path(path)?;
        let mut opts = open_options_no_follow();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path).map_err(|e| io_err("create", e))?;
        f.write_all(&bytes).map_err(|e| io_err("init", e))?;
        f.sync_all().map_err(|e| io_err("init sync", e))?;
        Ok(Self {
            path: path.to_path_buf(),
            issuer,
            seen: Mutex::new(Seen {
                len: bytes.len(),
                prefix_hash: sha256_of(&bytes),
            }),
        })
    }

    /// Open an **existing** store and fully verify it. A missing store is an error:
    /// it is never recreated empty here, because an empty registry resurrects every
    /// burned nonce (two signatures under one `k` leak the issuer key). Creation
    /// requires the explicit [`Self::create`] / [`Self::create_for_issuer`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WireError> {
        let store = Self {
            path: path.as_ref().to_path_buf(),
            issuer: None,
            seen: Mutex::new(Seen {
                len: 0,
                prefix_hash: sha256_of(&[]),
            }),
        };
        let mut f = store.lock_store_file()?;
        let (records, _bytes) = store.read_and_verify_locked(&mut f)?;
        drop(f);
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

    /// Open the store file (existing only, read+write) and take the OS lock on it.
    /// The final path component is never followed as a symlink (`O_NOFOLLOW` +
    /// `symlink_metadata`), so a retargeted alias cannot split the lock or
    /// replay a different WAL.
    fn lock_store_file(&self) -> Result<File, WireError> {
        refuse_symlink_store_path(&self.path)?;
        let mut opts = open_options_no_follow();
        opts.read(true).write(true);
        let f = opts.open(&self.path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                err(format!(
                    "SingleUseStore: registry {} is missing; refusing to recreate it \
                     empty (explicit create required)",
                    self.path.display()
                ))
            } else {
                io_err("open", e)
            }
        })?;
        for _ in 0..MAX_LOCK_ATTEMPTS {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(TryLockError::WouldBlock) => std::thread::sleep(LOCK_RETRY_DELAY),
                Err(TryLockError::Error(e)) => return Err(io_err("lock", e)),
            }
        }
        Err(err(
            "SingleUseStore: store file locked by another process (fail closed)",
        ))
    }

    /// Read + verify under the held OS lock, and check the file still extends what
    /// this handle last verified. Updates `seen` to the full verified contents.
    fn read_and_verify_locked(
        &self,
        f: &mut File,
    ) -> Result<(Vec<Record>, Vec<u8>), WireError> {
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
        let records = parse_records(&bytes)?;
        if self.issuer.is_some() && bound_issuer(&records) != self.issuer {
            return Err(err(
                "SingleUseStore: registry issuer binding changed (fail closed)",
            ));
        }
        let mut seen = self.seen.lock().map_err(|_| err("SingleUseStore: seen poisoned"))?;
        if seen.len > 0 {
            if bytes.len() < seen.len || sha256_of(&bytes[..seen.len]) != seen.prefix_hash {
                return Err(err(
                    "SingleUseStore: registry shrank or was replaced since this handle \
                     verified it (fail closed)",
                ));
            }
        }
        *seen = Seen {
            len: bytes.len(),
            prefix_hash: sha256_of(&bytes),
        };
        Ok((records, bytes))
    }

    fn append_and_sync_locked(
        &self,
        f: &mut File,
        prior: &[u8],
        frame: &[u8],
    ) -> Result<(), WireError> {
        f.seek(SeekFrom::End(0))
            .map_err(|e| io_err("append seek", e))?;
        f.write_all(frame).map_err(|e| io_err("append write", e))?;
        f.sync_all().map_err(|e| io_err("append sync", e))?;
        let mut h = Sha256::new();
        h.update(prior);
        h.update(frame);
        let prefix_hash = h.finalize();
        let mut seen = self.seen.lock().map_err(|_| err("SingleUseStore: seen poisoned"))?;
        *seen = Seen {
            len: prior.len() + frame.len(),
            prefix_hash,
        };
        Ok(())
    }

    /// Burn `nonce` forever (x-coordinate identity: `R` and `-R` are one burn).
    /// Returns `Ok(())` only after the burn record is appended and synced under the
    /// OS lock; a nonce already present (by any handle, path alias, or process) refuses.
    pub fn claim_burn_once(&self, nonce: NoncePoint33) -> Result<(), WireError> {
        let mut f = self.lock_store_file()?;
        let (records, bytes) = self.read_and_verify_locked(&mut f)?;
        if records
            .iter()
            .any(|r| matches!(r, Record::BurnNonce(n) if *n == nonce))
        {
            return Err(err("SingleUseStore: nonce point already burned"));
        }
        self.append_and_sync_locked(
            &mut f,
            &bytes,
            &encode_record(RECORD_KIND_BURN_NONCE, nonce.as_bytes(), &[0u8; 32]),
        )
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
        let mut f = self.lock_store_file()?;
        let (records, bytes) = self.read_and_verify_locked(&mut f)?;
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
        self.append_and_sync_locked(
            &mut f,
            &bytes,
            &encode_record(RECORD_KIND_PIN_DIGEST, &leaf.to_bytes(), &digest),
        )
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
        for i in 1u32..=5_000 {
            let mut pt = [0u8; 33];
            pt[0] = 0x02;
            pt[1..5].copy_from_slice(&i.to_be_bytes());
            wal.extend_from_slice(&encode_record(RECORD_KIND_BURN_NONCE, &pt, &[0u8; 32]));
        }
        let parsed = parse_records(&wal).expect("5,000 unique burn records must parse cleanly");
        assert_eq!(parsed.len(), 5_000);

        // Appending a duplicate of record #1 with opposite compressed prefix (0x03 = -R)
        // must fail closed as a corrupt duplicate burn.
        let mut dup = [0u8; 33];
        dup[0] = 0x03;
        dup[1..5].copy_from_slice(&1u32.to_be_bytes());
        wal.extend_from_slice(&encode_record(RECORD_KIND_BURN_NONCE, &dup, &[0u8; 32]));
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
            assert_eq!(mode, 0o600, "SingleUseStore WAL must be created with 0600 permissions");
        }
        let mut pt = [0u8; 33];
        pt[0] = 0x02;
        pt[32] = 0x42;
        let nonce = NoncePoint33::from_array(pt).unwrap();
        store.claim_burn_once(nonce).expect("first burn");
        assert!(store.claim_burn_once(nonce).is_err(), "second burn must fail");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn snapshot_digest_bitflip_is_refused() {
        let mut set = WotsLeafPinSet::new();
        let key = WotsLeafKey { pq_root: [0x11; 32], leaf_index: 3 };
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
        // claim re-opens by path and must refuse rather than follow.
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
}
