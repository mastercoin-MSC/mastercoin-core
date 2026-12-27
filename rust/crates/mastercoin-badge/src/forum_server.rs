//! Blind E2EE MSC-Badge-Gated L2 Forum Relay Server & Authenticated Crash-Safe WAL Store.
//!
//! Security & privacy model:
//! - **100% blind relay:** The server never possesses any [`crate::ForumRoomKey`] and never sees
//!   plaintext message bodies. It stores only verified [`AdmittedMember`] public metadata,
//!   committed [`ShieldedMscNotePublic`] rings, and [`EncryptedForumEnvelope`] ciphertext blobs.
//! - **Zero forced tolling / opt-in MSC badges:** Rooms can gate entry on any [`MscTier`]
//!   (Mode A L1 BIP-340 or Mode B ZK Bulletproofs + dual-key linkable ring) with deterministic
//!   cross-forum-unlinkable anti-Sybil nullifiers.
//! - **Crash-safe authenticated WAL:** Every state transition is persisted to an append-only
//!   SHA-256-authenticated WAL (`forum_relay.wal`) with `sync_data()`, failing closed on any
//!   tampered or corrupted line on reload.
//! - **Tamper-evident L1 anchoring:** Every post response and proof endpoint returns the live
//!   RFC 9162 §2.1 `history_merkle_root` and compact 49-byte `MCFB` v1 `AnyData` payload ready
//!   for optional Bitcoin L1 anchoring (`59B OP_RETURN <= 83B`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mastercoin_shielded::secp256k1::zeroize_bytes;
use mastercoin_shielded::zeroize::ct_eq_bytes;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, Network};

use crate::forum::{
    AdmittedMember, EncryptedForumEnvelope, ForumInclusionProof, ForumRoomLog,
};
use crate::l1_badge::{L1BadgeProof, L1BalanceSnapshot};
use crate::tiers::{validate_scope_id, MscTier};
use crate::zk_badge::{
    decode_zk_ring_bytes, encode_zk_ring_bytes, ShieldedMscNotePublic, ZkMscBadgeProof,
};

/// Maximum HTTP request header size (`8 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
/// Maximum HTTP request body size (`256 KiB` — fits largest 1,024-member ZK proof + envelope).
pub const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
/// Default maximum gated rooms hosted by one relay instance.
pub const DEFAULT_MAX_ROOMS: usize = 256;
/// Maximum posts returned in a single `GET /v1/rooms/<id>/posts` page.
pub const MAX_POSTS_PAGE_LIMIT: usize = 200;
/// Maximum concurrent in-flight HTTP client handler threads (bounds Slowloris memory/threads).
pub const MAX_CONCURRENT_CONNS: usize = 32;

const WAL_FILENAME: &str = "forum_relay.wal";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_READ_DEADLINE: Duration = Duration::from_secs(5);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Constant-time byte-slice comparison that does NOT short-circuit on length mismatch,
/// preventing response timing from leaking `admin_token.len()`.
fn ct_eq_no_len_leak(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= usize::from(ab ^ bb);
    }
    std::hint::black_box(diff) == 0
}

/// Configuration for [`ForumRelayServer`].
///
/// `admin_token` is redacted in `Debug` output and volatile-zeroized on `Drop`.
#[derive(Clone)]
pub struct ForumRelayConfig {
    pub bind_addr: SocketAddr,
    /// Must stay `false` unless explicitly deployed behind a reverse proxy or Tor onion service.
    pub allow_non_loopback: bool,
    /// Directory where `forum_relay.wal` is persisted (`None` = in-memory ephemeral mode).
    pub data_dir: Option<PathBuf>,
    /// Bearer token required on admin-only routes (`POST /v1/rooms`, `/ring`, `/admit-l1`).
    /// Empty or `None` fails closed (`403 Forbidden`) on admin routes.
    pub admin_token: Option<String>,
    /// Maximum rooms hosted concurrently (bounds relay memory).
    pub max_rooms: usize,
    /// Minimum L1 holding age (in blocks) enforced on `/admit-l1`.
    pub min_l1_age_blocks: u32,
}

impl std::fmt::Debug for ForumRelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForumRelayConfig")
            .field("bind_addr", &self.bind_addr)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("data_dir", &self.data_dir)
            .field("admin_token", &self.admin_token.as_ref().map(|_| "[REDACTED]"))
            .field("max_rooms", &self.max_rooms)
            .field("min_l1_age_blocks", &self.min_l1_age_blocks)
            .finish()
    }
}

impl Drop for ForumRelayConfig {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.admin_token {
            // SAFETY: overwriting every byte with 0x00 preserves valid UTF-8.
            unsafe { zeroize_bytes(tok.as_bytes_mut()) };
            tok.clear();
        }
    }
}

impl ForumRelayConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.allow_non_loopback && !self.bind_addr.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback bind address {} without explicit allow_non_loopback=true",
                self.bind_addr
            ));
        }
        if self.max_rooms == 0 || self.max_rooms > 4096 {
            return Err("max_rooms must be in 1..=4096".to_string());
        }
        Ok(())
    }

    fn verify_admin_token(&self, supplied: Option<&str>) -> Result<(), (u16, &'static str)> {
        let Some(ref expected) = self.admin_token else {
            return Err((403, "admin routes disabled (no admin_token configured)"));
        };
        if expected.is_empty() {
            return Err((403, "admin routes disabled (empty admin_token)"));
        }
        let Some(got) = supplied else {
            return Err((401, "missing X-Forum-Admin bearer token"));
        };
        if !ct_eq_no_len_leak(got.as_bytes(), expected.as_bytes()) {
            return Err((401, "invalid X-Forum-Admin bearer token"));
        }
        Ok(())
    }
}

struct HostedRoom {
    log: ForumRoomLog,
    ring: Vec<ShieldedMscNotePublic>,
    envelopes: Vec<EncryptedForumEnvelope>,
}

/// Crash-safe blind E2EE forum room store backed by an optional SHA-256-authenticated WAL.
pub struct ForumRelayStore {
    rooms: BTreeMap<String, HostedRoom>,
    max_rooms: usize,
    wal_path: Option<PathBuf>,
}

impl ForumRelayStore {
    /// Open (or initialize) a [`ForumRelayStore`], replaying and authenticating any existing WAL.
    pub fn open(data_dir: Option<&Path>, max_rooms: usize) -> Result<Self, String> {
        if max_rooms == 0 || max_rooms > 4096 {
            return Err("max_rooms must be in 1..=4096".to_string());
        }
        let wal_path = match data_dir {
            Some(dir) => {
                fs::create_dir_all(dir)
                    .map_err(|e| format!("create data_dir {}: {e}", dir.display()))?;
                Some(dir.join(WAL_FILENAME))
            }
            None => None,
        };
        let mut store = Self {
            rooms: BTreeMap::new(),
            max_rooms,
            wal_path: None, // disabled during replay so we don't duplicate WAL records
        };
        if let Some(ref path) = wal_path {
            if path.exists() {
                store.replay_wal(path)?;
            }
        }
        store.wal_path = wal_path;
        Ok(store)
    }

    fn replay_wal(&mut self, path: &Path) -> Result<(), String> {
        let file = File::open(path).map_err(|e| format!("open WAL {}: {e}", path.display()))?;
        let reader = BufReader::new(file);
        for (line_idx, line_res) in reader.lines().enumerate() {
            let line_no = line_idx + 1;
            let line = line_res
                .map_err(|e| format!("WAL read error at line {line_no}: {e}"))?;
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.splitn(3, '|').collect();
            if parts.len() != 3 || parts[0] != "V1" {
                return Err(format!("corrupt WAL header at line {line_no}"));
            }
            let expected_hash = hex::decode(parts[1])
                .map_err(|_| format!("invalid WAL checksum hex at line {line_no}"))?;
            if expected_hash.len() != 32 {
                return Err(format!("invalid WAL checksum length at line {line_no}"));
            }
            let actual_hash = sha256(parts[2].as_bytes());
            if !ct_eq_bytes(&expected_hash, &actual_hash) {
                return Err(format!("WAL checksum mismatch at line {line_no} (tampered or torn record)"));
            }
            self.apply_wal_payload(parts[2])
                .map_err(|e| format!("WAL replay failed at line {line_no}: {e}"))?;
        }
        Ok(())
    }

    fn apply_wal_payload(&mut self, payload: &str) -> Result<(), String> {
        let fields: Vec<&str> = payload.split('|').collect();
        match fields.first().copied() {
            Some("ROOM") if fields.len() == 5 => {
                let forum_id = fields[1];
                let network = parse_network_name(fields[2])?;
                let epoch: u64 = fields[3]
                    .parse()
                    .map_err(|_| "invalid WAL room epoch".to_string())?;
                let min_willets: u64 = fields[4]
                    .parse()
                    .map_err(|_| "invalid WAL min_tier_willets".to_string())?;
                let min_tier = MscTier::from_min_willets(min_willets)?;
                self.create_room_inner(network, forum_id, epoch, min_tier, Vec::new(), false)
            }
            Some("RING") if fields.len() == 3 => {
                let forum_id = fields[1];
                let raw = hex::decode(fields[2]).map_err(|_| "invalid WAL ring hex".to_string())?;
                let ring = decode_zk_ring_bytes(&raw)?;
                self.set_room_ring_inner(forum_id, ring, false)
            }
            Some("MEMBER") if fields.len() == 6 => {
                let forum_id = fields[1];
                let nf_b = hex::decode(fields[2]).map_err(|_| "invalid WAL nullifier hex".to_string())?;
                if nf_b.len() != 33 {
                    return Err("invalid WAL nullifier len".to_string());
                }
                let mut scoped_nullifier = [0u8; 33];
                scoped_nullifier.copy_from_slice(&nf_b);
                let tier_w: u64 = fields[3]
                    .parse()
                    .map_err(|_| "invalid WAL member tier".to_string())?;
                let tier = MscTier::from_min_willets(tier_w)?;
                let handle_b = hex::decode(fields[4]).map_err(|_| "invalid WAL handle hex".to_string())?;
                let handle = String::from_utf8(handle_b)
                    .map_err(|_| "invalid WAL handle UTF-8".to_string())?;
                let pk_b = hex::decode(fields[5]).map_err(|_| "invalid WAL posting_pk hex".to_string())?;
                if pk_b.len() != 32 {
                    return Err("invalid WAL posting_pk len".to_string());
                }
                let mut posting_pubkey_xonly = [0u8; 32];
                posting_pubkey_xonly.copy_from_slice(&pk_b);
                let room = self
                    .rooms
                    .get_mut(forum_id)
                    .ok_or_else(|| format!("WAL MEMBER for unknown room '{forum_id}'"))?;
                room.log.restore_admitted_member(AdmittedMember {
                    scoped_nullifier,
                    tier,
                    handle,
                    posting_pubkey_xonly,
                })
            }
            Some("POST") if fields.len() == 3 => {
                let forum_id = fields[1];
                let raw = hex::decode(fields[2]).map_err(|_| "invalid WAL post hex".to_string())?;
                let env = EncryptedForumEnvelope::from_bytes(&raw)?;
                let room = self
                    .rooms
                    .get_mut(forum_id)
                    .ok_or_else(|| format!("WAL POST for unknown room '{forum_id}'"))?;
                room.log.append_encrypted_envelope(&env)?;
                room.envelopes.push(env);
                Ok(())
            }
            _ => Err("unknown or malformed WAL record".to_string()),
        }
    }

    fn append_wal(&self, payload: &str) -> Result<(), String> {
        let Some(ref path) = self.wal_path else {
            return Ok(());
        };
        if payload.contains('\n') || payload.contains('\r') {
            return Err("WAL payload must not contain line breaks".to_string());
        }
        let digest = sha256(payload.as_bytes());
        let line = format!("V1|{}|{}\n", hex::encode(&digest), payload);
        let existed = path.exists();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .map_err(|e| format!("open WAL {} for append: {e}", path.display()))?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let _ = existed;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("write WAL: {e}"))?;
        f.sync_data().map_err(|e| format!("sync WAL: {e}"))?;
        Ok(())
    }

    pub fn create_room(
        &mut self,
        network: Network,
        forum_id: &str,
        epoch: u64,
        min_tier: MscTier,
        ring: Vec<ShieldedMscNotePublic>,
    ) -> Result<(), String> {
        self.create_room_inner(network, forum_id, epoch, min_tier, ring, true)
    }

    fn create_room_inner(
        &mut self,
        network: Network,
        forum_id: &str,
        epoch: u64,
        min_tier: MscTier,
        ring: Vec<ShieldedMscNotePublic>,
        persist: bool,
    ) -> Result<(), String> {
        validate_scope_id(forum_id)?;
        min_tier.validate()?;
        if self.rooms.contains_key(forum_id) {
            return Err(format!("room '{forum_id}' already exists"));
        }
        if self.rooms.len() >= self.max_rooms {
            return Err(format!("room limit ({}) reached", self.max_rooms));
        }
        let encoded_ring = if !ring.is_empty() {
            Some(encode_zk_ring_bytes(&ring)?)
        } else {
            None
        };
        let log = ForumRoomLog::new(network, forum_id, epoch, min_tier)?;
        if persist {
            let rec = format!(
                "ROOM|{}|{}|{}|{}",
                forum_id,
                network_name(network),
                epoch,
                min_tier.min_willets()
            );
            self.append_wal(&rec)?;
            if let Some(ring_bytes) = encoded_ring {
                self.append_wal(&format!("RING|{}|{}", forum_id, hex::encode(&ring_bytes)))?;
            }
        }
        self.rooms.insert(
            forum_id.to_string(),
            HostedRoom {
                log,
                ring,
                envelopes: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn set_room_ring(
        &mut self,
        forum_id: &str,
        ring: Vec<ShieldedMscNotePublic>,
    ) -> Result<(), String> {
        self.set_room_ring_inner(forum_id, ring, true)
    }

    fn set_room_ring_inner(
        &mut self,
        forum_id: &str,
        ring: Vec<ShieldedMscNotePublic>,
        persist: bool,
    ) -> Result<(), String> {
        let encoded = encode_zk_ring_bytes(&ring)?;
        if !self.rooms.contains_key(forum_id) {
            return Err(format!("unknown room '{forum_id}'"));
        }
        if persist {
            self.append_wal(&format!("RING|{}|{}", forum_id, hex::encode(&encoded)))?;
        }
        if let Some(room) = self.rooms.get_mut(forum_id) {
            room.ring = ring;
        }
        Ok(())
    }

    pub fn admit_zk(
        &mut self,
        forum_id: &str,
        badge: &ZkMscBadgeProof,
    ) -> Result<AdmittedMember, (u16, String)> {
        let (staged_log, member) = {
            let room = self
                .rooms
                .get(forum_id)
                .ok_or_else(|| (404u16, format!("unknown room '{forum_id}'")))?;
            if room.ring.is_empty() {
                return Err((400, "room has no committed ZK MSC ring configured".to_string()));
            }
            let mut staged = room.log.clone();
            let member = staged.admit_zk_member(&room.ring, badge).map_err(|e| {
                let code = if e.contains("duplicate") { 409 } else { 400 };
                (code, e)
            })?;
            (staged, member)
        };
        let rec = format!(
            "MEMBER|{}|{}|{}|{}|{}",
            forum_id,
            hex::encode(&member.scoped_nullifier),
            member.tier.min_willets(),
            hex::encode(member.handle.as_bytes()),
            hex::encode(&member.posting_pubkey_xonly),
        );
        self.append_wal(&rec).map_err(|e| (500u16, e))?;
        if let Some(room) = self.rooms.get_mut(forum_id) {
            room.log = staged_log;
        }
        Ok(member)
    }

    pub fn admit_l1(
        &mut self,
        forum_id: &str,
        badge: &L1BadgeProof,
        min_required_age_blocks: u32,
        snapshot: L1BalanceSnapshot,
    ) -> Result<AdmittedMember, (u16, String)> {
        let (staged_log, member) = {
            let room = self
                .rooms
                .get(forum_id)
                .ok_or_else(|| (404u16, format!("unknown room '{forum_id}'")))?;
            let mut staged = room.log.clone();
            let member = staged
                .admit_l1_member(badge, min_required_age_blocks, snapshot)
                .map_err(|e| {
                    let code = if e.contains("duplicate") { 409 } else { 400 };
                    (code, e)
                })?;
            (staged, member)
        };
        let rec = format!(
            "MEMBER|{}|{}|{}|{}|{}",
            forum_id,
            hex::encode(&member.scoped_nullifier),
            member.tier.min_willets(),
            hex::encode(member.handle.as_bytes()),
            hex::encode(&member.posting_pubkey_xonly),
        );
        self.append_wal(&rec).map_err(|e| (500u16, e))?;
        if let Some(room) = self.rooms.get_mut(forum_id) {
            room.log = staged_log;
        }
        Ok(member)
    }

    pub fn submit_post(
        &mut self,
        forum_id: &str,
        envelope: EncryptedForumEnvelope,
    ) -> Result<(u64, [u8; 32], [u8; 32], Vec<u8>), (u16, String)> {
        let raw_env = envelope.to_bytes().map_err(|e| (400u16, e))?;
        let (staged_log, post_seq, digest, root, anchor) = {
            let room = self
                .rooms
                .get(forum_id)
                .ok_or_else(|| (404u16, format!("unknown room '{forum_id}'")))?;
            let mut staged = room.log.clone();
            let digest = staged
                .append_encrypted_envelope(&envelope)
                .map_err(|e| (400u16, e))?;
            let root = staged.history_merkle_root().map_err(|e| (500u16, e))?;
            let anchor = staged.l1_anchor_payload().map_err(|e| (500u16, e))?;
            (staged, envelope.post_seq, digest, root, anchor)
        };
        self.append_wal(&format!("POST|{}|{}", forum_id, hex::encode(&raw_env)))
            .map_err(|e| (500u16, e))?;
        if let Some(room) = self.rooms.get_mut(forum_id) {
            room.log = staged_log;
            room.envelopes.push(envelope);
        }
        Ok((post_seq, digest, root, anchor))
    }

    pub fn room_count(&self) -> usize {
        self.rooms.len()
    }

    pub fn room_root(&self, forum_id: &str) -> Result<[u8; 32], String> {
        let room = self
            .rooms
            .get(forum_id)
            .ok_or_else(|| format!("unknown room '{forum_id}'"))?;
        room.log.history_merkle_root()
    }

    pub fn room_proof(&self, forum_id: &str, post_seq: u64) -> Result<(ForumInclusionProof, [u8; 32]), (u16, String)> {
        let room = self
            .rooms
            .get(forum_id)
            .ok_or_else(|| (404u16, format!("unknown room '{forum_id}'")))?;
        let proof = room.log.inclusion_proof(post_seq).map_err(|e| (404u16, e))?;
        let root = room.log.history_merkle_root().map_err(|e| (500u16, e))?;
        Ok((proof, root))
    }
}

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn try_acquire_conn_slot(active: &Arc<AtomicUsize>, max: usize) -> Option<ActiveConnGuard> {
    let mut cur = active.load(Ordering::SeqCst);
    loop {
        if cur >= max {
            return None;
        }
        match active.compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => {
                return Some(ActiveConnGuard {
                    active: Arc::clone(active),
                })
            }
            Err(actual) => cur = actual,
        }
    }
}

/// Live blind E2EE HTTP/1.1 forum relay server handle.
pub struct ForumRelayServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ForumRelayServer {
    /// Start the hardened blind E2EE HTTP relay server on `cfg.bind_addr`.
    pub fn spawn(cfg: ForumRelayConfig) -> Result<Self, String> {
        cfg.validate()?;
        let store = ForumRelayStore::open(cfg.data_dir.as_deref(), cfg.max_rooms)?;
        let listener = TcpListener::bind(cfg.bind_addr)
            .map_err(|e| format!("bind {}: {e}", cfg.bind_addr))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let shared = Arc::new(Mutex::new(store));
        let cfg = Arc::new(cfg);
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let Some(slot_guard) =
                            try_acquire_conn_slot(&active_conns, MAX_CONCURRENT_CONNS)
                        else {
                            // Never block the accept thread on overload shedding:
                            // attempt a single non-blocking 503 write and drop immediately.
                            let _ = stream.set_nonblocking(true);
                            let body = err_json("server busy: max concurrent connections reached");
                            let resp = format!(
                                "HTTP/1.1 503 Service Unavailable\r\n\
                                 Content-Type: application/json; charset=utf-8\r\n\
                                 Content-Length: {}\r\n\
                                 Cache-Control: no-store\r\n\
                                 X-Content-Type-Options: nosniff\r\n\
                                 Connection: close\r\n\r\n\
                                 {}",
                                body.len(),
                                body
                            );
                            let _ = stream.write(resp.as_bytes());
                            continue;
                        };
                        let _ = stream.set_nonblocking(false);
                        let shared_c = Arc::clone(&shared);
                        let cfg_c = Arc::clone(&cfg);
                        if thread::Builder::new()
                            .name("forum-relay-conn".to_string())
                            .spawn(move || {
                                let _guard = slot_guard;
                                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                                handle_connection(stream, &shared_c, &cfg_c);
                            })
                            .is_err()
                        {
                            // `slot_guard` drops automatically if OS thread spawn fails.
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                    Err(_) => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ForumRelayServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    store: &Arc<Mutex<ForumRelayStore>>,
    cfg: &ForumRelayConfig,
) {
    let req = match read_http_request(&mut stream, TOTAL_READ_DEADLINE) {
        Ok(r) => r,
        Err((code, msg)) => {
            let _ = write_json_response(&mut stream, code, &err_json(msg));
            return;
        }
    };
    let (status, body) = dispatch_request(&req, store, cfg);
    let _ = write_json_response(&mut stream, status, &body);
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    admin_token: Option<String>,
    body: Vec<u8>,
}

fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, (u16, &'static str)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((408, "request read deadline exceeded"));
    }
    let _ = stream.set_read_timeout(Some(remaining));
    match stream.read(buf) {
        Ok(n) => Ok(n),
        Err(ref e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            Err((408, "request read deadline exceeded"))
        }
        Err(_) => Err((400, "I/O error reading HTTP request")),
    }
}

fn read_http_request(
    stream: &mut TcpStream,
    total_deadline: Duration,
) -> Result<HttpRequest, (u16, &'static str)> {
    let deadline = Instant::now() + total_deadline;
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let header_end = loop {
        match read_with_deadline(stream, &mut byte, deadline)? {
            0 => return Err((400, "unexpected EOF before HTTP headers completed")),
            _ => {
                head.push(byte[0]);
                if head.len() > MAX_HTTP_HEADER_BYTES {
                    return Err((431, "HTTP request headers exceed 8 KiB limit"));
                }
                if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
                    break head.len() - 4;
                }
            }
        }
    };
    let head_str = std::str::from_utf8(&head[..header_end])
        .map_err(|_| (400u16, "HTTP headers must be valid UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or((400u16, "missing HTTP request line"))?;
    if req_line.contains('\n') || req_line.contains('\r') {
        return Err((400, "malformed HTTP request line"));
    }
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or((400u16, "missing HTTP method"))?;
    let target = parts.next().ok_or((400u16, "missing HTTP target"))?;
    let version = parts.next().ok_or((400u16, "missing HTTP version"))?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err((400, "unsupported or malformed HTTP request line"));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err((400, "invalid HTTP target path"));
    }

    let mut content_len: Option<usize> = None;
    let mut admin_token: Option<String> = None;
    let mut saw_admin = false;
    for line in lines {
        if line.contains('\n') || line.contains('\r') {
            return Err((400, "bare LF/CR inside HTTP header"));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "malformed HTTP header"));
        };
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err((400, "invalid HTTP header name"));
        }
        let name = k.to_ascii_lowercase();
        let val = v.trim();
        match name.as_str() {
            "transfer-encoding" => {
                return Err((400, "Transfer-Encoding is not supported (smuggling rejected)"));
            }
            "content-length" => {
                if content_len.is_some() {
                    return Err((400, "duplicate Content-Length header"));
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err((400, "invalid Content-Length header"));
                }
                let n: usize = val
                    .parse()
                    .map_err(|_| (413u16, "Content-Length exceeds limit"))?;
                if n > MAX_HTTP_BODY_BYTES {
                    return Err((413, "request body exceeds 256 KiB limit"));
                }
                content_len = Some(n);
            }
            "x-forum-admin" => {
                if saw_admin {
                    return Err((400, "duplicate X-Forum-Admin header"));
                }
                saw_admin = true;
                admin_token = Some(val.to_string());
            }
            "authorization" => {
                if saw_admin {
                    return Err((400, "duplicate authorization header"));
                }
                saw_admin = true;
                let stripped = val.strip_prefix("Bearer ").unwrap_or(val);
                admin_token = Some(stripped.to_string());
            }
            _ => {}
        }
    }

    let body_len = content_len.unwrap_or(0);
    let mut body = vec![0u8; body_len];
    let mut read_so_far = 0usize;
    while read_so_far < body_len {
        let n = read_with_deadline(stream, &mut body[read_so_far..], deadline)?;
        if n == 0 {
            return Err((400, "truncated HTTP request body"));
        }
        read_so_far += n;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    Ok(HttpRequest {
        method: method.to_string(),
        path,
        query,
        admin_token,
        body,
    })
}

fn write_json_response(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n\
         {}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    // Bounded lingering drain so macOS/BSD kernels do not emit TCP RST when
    // unread request body bytes remain on early 400/401/413 rejections.
    // Enforce a strict cumulative wall-clock deadline so a trickling peer
    // cannot extend the drain beyond 50ms by sending 1 byte per read timeout.
    const LINGER_DRAIN_DEADLINE: Duration = Duration::from_millis(50);
    let drain_deadline = Instant::now() + LINGER_DRAIN_DEADLINE;
    let mut drain = [0u8; 512];
    let mut drained = 0usize;
    while drained < 8192 {
        let Some(rem) = drain_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if rem.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
    Ok(())
}

fn dispatch_request(
    req: &HttpRequest,
    store: &Arc<Mutex<ForumRelayStore>>,
    cfg: &ForumRelayConfig,
) -> (u16, String) {
    if req.path == "/health" {
        if req.method != "GET" {
            return (405, err_json("method not allowed"));
        }
        let Ok(guard) = store.lock() else {
            return (500, err_json("store lock poisoned"));
        };
        return (
            200,
            format!(
                r#"{{"ok":true,"service":"mastercoin-badge-forum-relay","blind_e2ee":true,"room_count":{}}}"#,
                guard.room_count()
            ),
        );
    }

    if req.path == "/v1/rooms" {
        return match req.method.as_str() {
            "GET" => handle_list_rooms(store),
            "POST" => {
                if let Err((code, msg)) = cfg.verify_admin_token(req.admin_token.as_deref()) {
                    return (code, err_json(msg));
                }
                handle_create_room(&req.body, store)
            }
            _ => (405, err_json("method not allowed")),
        };
    }

    if let Some(rest) = req.path.strip_prefix("/v1/rooms/") {
        let segs: Vec<&str> = rest.split('/').collect();
        if segs.len() < 2 || segs.len() > 3 {
            return (404, err_json("unknown room endpoint"));
        }
        let forum_id = match percent_decode_segment(segs[0]) {
            Ok(s) => s,
            Err(e) => return (400, err_json(&e)),
        };
        if validate_scope_id(&forum_id).is_err() {
            return (400, err_json("invalid forum_id in URL path"));
        }

        match (req.method.as_str(), segs.as_slice()) {
            ("POST", [_, "ring"]) => {
                if let Err((code, msg)) = cfg.verify_admin_token(req.admin_token.as_deref()) {
                    return (code, err_json(msg));
                }
                handle_set_ring(&forum_id, &req.body, store)
            }
            ("POST", [_, "admit-zk"]) => handle_admit_zk(&forum_id, &req.body, store),
            ("POST", [_, "admit-l1"]) => {
                if let Err((code, msg)) = cfg.verify_admin_token(req.admin_token.as_deref()) {
                    return (code, err_json(msg));
                }
                handle_admit_l1(&forum_id, &req.body, store, cfg.min_l1_age_blocks)
            }
            ("GET", [_, "members"]) => handle_list_members(&forum_id, store),
            ("POST", [_, "posts"]) => handle_submit_post(&forum_id, &req.body, store),
            ("GET", [_, "posts"]) => handle_list_posts(&forum_id, &req.query, store),
            ("GET", [_, "proof", seq_str]) => {
                let Ok(seq) = seq_str.parse::<u64>() else {
                    return (400, err_json("invalid post_seq integer"));
                };
                handle_get_proof(&forum_id, seq, store)
            }
            _ => (404, err_json("unknown room route or method")),
        }
    } else {
        (404, err_json("not found"))
    }
}

fn handle_list_rooms(store: &Arc<Mutex<ForumRelayStore>>) -> (u16, String) {
    let Ok(guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    let mut items = Vec::with_capacity(guard.rooms.len());
    for room in guard.rooms.values() {
        let root_json = match room.log.history_merkle_root() {
            Ok(r) => format!(r#""{}""#, hex::encode(&r)),
            Err(_) => "null".to_string(),
        };
        let anchor_json = match room.log.l1_anchor_payload() {
            Ok(a) => format!(r#""{}""#, hex::encode(&a)),
            Err(_) => "null".to_string(),
        };
        items.push(format!(
            r#"{{"forum_id":"{}","network":"{}","epoch":{},"min_tier":"{}","min_tier_willets":{},"ring_size":{},"member_count":{},"post_count":{},"history_merkle_root_hex":{},"l1_anchor_payload_hex":{}}}"#,
            json_escape(&room.log.forum_id),
            network_name(room.log.network),
            room.log.epoch,
            json_escape(&room.log.min_tier.label()),
            room.log.min_tier.min_willets(),
            room.ring.len(),
            room.log.member_count(),
            room.log.post_count(),
            root_json,
            anchor_json,
        ));
    }
    (200, format!(r#"{{"ok":true,"rooms":[{}]}}"#, items.join(",")))
}

fn handle_create_room(body: &[u8], store: &Arc<Mutex<ForumRelayStore>>) -> (u16, String) {
    let fields = match parse_flat_json_object(body) {
        Ok(m) => m,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(forum_id) = fields.get("forum_id").and_then(JsonVal::as_str) else {
        return (400, err_json("missing string 'forum_id'"));
    };
    let net_str = fields
        .get("network")
        .and_then(JsonVal::as_str)
        .unwrap_or("mainnet");
    let network = match parse_network_name(net_str) {
        Ok(n) => n,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(epoch) = fields.get("epoch").and_then(JsonVal::as_u64) else {
        return (400, err_json("missing unsigned integer 'epoch'"));
    };
    let Some(min_willets) = fields.get("min_tier_willets").and_then(JsonVal::as_u64) else {
        return (400, err_json("missing unsigned integer 'min_tier_willets'"));
    };
    let min_tier = match MscTier::from_min_willets(min_willets) {
        Ok(t) => t,
        Err(e) => return (400, err_json(&e)),
    };
    let ring = match fields.get("ring_hex") {
        None => Vec::new(),
        Some(v) => {
            let Some(h) = v.as_str() else {
                return (400, err_json("'ring_hex' must be a hex string"));
            };
            let Ok(raw) = hex::decode(h) else {
                return (400, err_json("invalid 'ring_hex'"));
            };
            match decode_zk_ring_bytes(&raw) {
                Ok(r) => r,
                Err(e) => return (400, err_json(&e)),
            }
        }
    };
    let Ok(mut guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    match guard.create_room(network, forum_id, epoch, min_tier, ring) {
        Ok(()) => (
            201,
            format!(
                r#"{{"ok":true,"forum_id":"{}","network":"{}","epoch":{},"min_tier":"{}"}}"#,
                json_escape(forum_id),
                network_name(network),
                epoch,
                json_escape(&min_tier.label())
            ),
        ),
        Err(e) => {
            let code = if e.contains("already exists") { 409 } else { 400 };
            (code, err_json(&e))
        }
    }
}

fn handle_set_ring(
    forum_id: &str,
    body: &[u8],
    store: &Arc<Mutex<ForumRelayStore>>,
) -> (u16, String) {
    let fields = match parse_flat_json_object(body) {
        Ok(m) => m,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(ring_hex) = fields.get("ring_hex").and_then(JsonVal::as_str) else {
        return (400, err_json("missing string 'ring_hex'"));
    };
    let Ok(raw) = hex::decode(ring_hex) else {
        return (400, err_json("invalid 'ring_hex'"));
    };
    let ring = match decode_zk_ring_bytes(&raw) {
        Ok(r) => r,
        Err(e) => return (400, err_json(&e)),
    };
    let ring_size = ring.len();
    let Ok(mut guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    match guard.set_room_ring(forum_id, ring) {
        Ok(()) => (
            200,
            format!(
                r#"{{"ok":true,"forum_id":"{}","ring_size":{}}}"#,
                json_escape(forum_id),
                ring_size
            ),
        ),
        Err(e) => {
            let code = if e.contains("unknown room") { 404 } else { 400 };
            (code, err_json(&e))
        }
    }
}

fn handle_admit_zk(
    forum_id: &str,
    body: &[u8],
    store: &Arc<Mutex<ForumRelayStore>>,
) -> (u16, String) {
    let fields = match parse_flat_json_object(body) {
        Ok(m) => m,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(badge_hex) = fields.get("badge_hex").and_then(JsonVal::as_str) else {
        return (400, err_json("missing string 'badge_hex'"));
    };
    let Ok(raw) = hex::decode(badge_hex) else {
        return (400, err_json("invalid 'badge_hex'"));
    };
    let proof = match ZkMscBadgeProof::from_bytes(&raw) {
        Ok(p) => p,
        Err(e) => return (400, err_json(&e)),
    };
    let Ok(mut guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    match guard.admit_zk(forum_id, &proof) {
        Ok(m) => (
            200,
            format!(
                r#"{{"ok":true,"mode":"zk","balance_disclosed":false,"member":{}}}"#,
                member_to_json(&m)
            ),
        ),
        Err((code, e)) => (code, err_json(&e)),
    }
}

fn handle_admit_l1(
    forum_id: &str,
    body: &[u8],
    store: &Arc<Mutex<ForumRelayStore>>,
    default_min_age: u32,
) -> (u16, String) {
    let fields = match parse_flat_json_object(body) {
        Ok(m) => m,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(badge_hex) = fields.get("badge_hex").and_then(JsonVal::as_str) else {
        return (400, err_json("missing string 'badge_hex'"));
    };
    let Ok(raw) = hex::decode(badge_hex) else {
        return (400, err_json("invalid 'badge_hex'"));
    };
    let proof = match L1BadgeProof::from_bytes(&raw) {
        Ok(p) => p,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(block_height) = fields
        .get("block_height")
        .and_then(JsonVal::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return (400, err_json("missing u32 'block_height'"));
    };
    let Some(msc_balance_willets) = fields.get("msc_balance_willets").and_then(JsonVal::as_u64) else {
        return (400, err_json("missing u64 'msc_balance_willets'"));
    };
    let Some(held_age_blocks) = fields
        .get("held_age_blocks")
        .and_then(JsonVal::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return (400, err_json("missing u32 'held_age_blocks'"));
    };
    let min_age = fields
        .get("min_required_age_blocks")
        .and_then(JsonVal::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(default_min_age)
        .max(default_min_age);

    let snapshot = L1BalanceSnapshot {
        network: proof.claim.network,
        holder_pubkey_xonly: proof.claim.holder_pubkey_xonly,
        block_height,
        msc_balance_willets,
        held_age_blocks,
    };
    let Ok(mut guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    match guard.admit_l1(forum_id, &proof, min_age, snapshot) {
        Ok(m) => (
            200,
            format!(r#"{{"ok":true,"mode":"l1","member":{}}}"#, member_to_json(&m)),
        ),
        Err((code, e)) => (code, err_json(&e)),
    }
}

fn handle_list_members(forum_id: &str, store: &Arc<Mutex<ForumRelayStore>>) -> (u16, String) {
    let Ok(guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    let Some(room) = guard.rooms.get(forum_id) else {
        return (404, err_json("unknown room"));
    };
    let items: Vec<String> = room.log.members().map(member_to_json).collect();
    (200, format!(r#"{{"ok":true,"members":[{}]}}"#, items.join(",")))
}

fn handle_submit_post(
    forum_id: &str,
    body: &[u8],
    store: &Arc<Mutex<ForumRelayStore>>,
) -> (u16, String) {
    let fields = match parse_flat_json_object(body) {
        Ok(m) => m,
        Err(e) => return (400, err_json(&e)),
    };
    let Some(env_hex) = fields.get("envelope_hex").and_then(JsonVal::as_str) else {
        return (400, err_json("missing string 'envelope_hex'"));
    };
    let Ok(raw) = hex::decode(env_hex) else {
        return (400, err_json("invalid 'envelope_hex'"));
    };
    let env = match EncryptedForumEnvelope::from_bytes(&raw) {
        Ok(e) => e,
        Err(e) => return (400, err_json(&e)),
    };
    let Ok(mut guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    match guard.submit_post(forum_id, env) {
        Ok((post_seq, digest, root, anchor)) => (
            201,
            format!(
                r#"{{"ok":true,"post_seq":{},"commitment_digest_hex":"{}","history_merkle_root_hex":"{}","l1_anchor_payload_hex":"{}"}}"#,
                post_seq,
                hex::encode(&digest),
                hex::encode(&root),
                hex::encode(&anchor),
            ),
        ),
        Err((code, e)) => (code, err_json(&e)),
    }
}

fn handle_list_posts(
    forum_id: &str,
    query: &str,
    store: &Arc<Mutex<ForumRelayStore>>,
) -> (u16, String) {
    let mut since: u64 = 0;
    let mut limit: usize = 50;
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "since" => {
                    let Ok(n) = v.parse::<u64>() else {
                        return (400, err_json("invalid 'since' query parameter"));
                    };
                    since = n;
                }
                "limit" => {
                    let Ok(n) = v.parse::<usize>() else {
                        return (400, err_json("invalid 'limit' query parameter"));
                    };
                    if n == 0 || n > MAX_POSTS_PAGE_LIMIT {
                        return (400, err_json("limit must be in 1..=200"));
                    }
                    limit = n;
                }
                _ => {}
            }
        }
    }
    let Ok(guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    let Some(room) = guard.rooms.get(forum_id) else {
        return (404, err_json("unknown room"));
    };
    let mut posts = Vec::new();
    for env in room.envelopes.iter().filter(|e| e.post_seq > since).take(limit) {
        let Ok(raw) = env.to_bytes() else {
            return (500, err_json("envelope encoding failed"));
        };
        posts.push(format!(
            r#"{{"post_seq":{},"envelope_hex":"{}","commitment_digest_hex":"{}"}}"#,
            env.post_seq,
            hex::encode(&raw),
            hex::encode(&env.commitment_digest()),
        ));
    }
    let root_json = match room.log.history_merkle_root() {
        Ok(r) => format!(r#""{}""#, hex::encode(&r)),
        Err(_) => "null".to_string(),
    };
    let anchor_json = match room.log.l1_anchor_payload() {
        Ok(a) => format!(r#""{}""#, hex::encode(&a)),
        Err(_) => "null".to_string(),
    };
    (
        200,
        format!(
            r#"{{"ok":true,"post_count":{},"history_merkle_root_hex":{},"l1_anchor_payload_hex":{},"posts":[{}]}}"#,
            room.envelopes.len(),
            root_json,
            anchor_json,
            posts.join(",")
        ),
    )
}

fn handle_get_proof(
    forum_id: &str,
    post_seq: u64,
    store: &Arc<Mutex<ForumRelayStore>>,
) -> (u16, String) {
    let Ok(guard) = store.lock() else {
        return (500, err_json("store lock poisoned"));
    };
    match guard.room_proof(forum_id, post_seq) {
        Ok((proof, root)) => {
            let sibs: Vec<String> = proof
                .siblings
                .iter()
                .map(|s| format!(r#""{}""#, hex::encode(s)))
                .collect();
            (
                200,
                format!(
                    r#"{{"ok":true,"leaf_index":{},"tree_size":{},"envelope_digest_hex":"{}","siblings_hex":[{}],"history_merkle_root_hex":"{}"}}"#,
                    proof.leaf_index,
                    proof.tree_size,
                    hex::encode(&proof.envelope_digest),
                    sibs.join(","),
                    hex::encode(&root),
                ),
            )
        }
        Err((code, e)) => (code, err_json(&e)),
    }
}

fn member_to_json(m: &AdmittedMember) -> String {
    format!(
        r#"{{"scoped_nullifier_hex":"{}","tier":"{}","tier_willets":{},"handle":"{}","posting_pubkey_xonly_hex":"{}"}}"#,
        hex::encode(&m.scoped_nullifier),
        json_escape(&m.tier.label()),
        m.tier.min_willets(),
        json_escape(&m.handle),
        hex::encode(&m.posting_pubkey_xonly),
    )
}

fn network_name(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

fn parse_network_name(s: &str) -> Result<Network, String> {
    Network::from_str_name(s).map_err(|_| format!("unsupported network '{s}'"))
}

fn percent_decode_segment(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in URL path".to_string());
            }
            let h = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "invalid percent-encoding".to_string())?;
            let b = u8::from_str_radix(h, 16)
                .map_err(|_| "invalid hex in percent-encoding".to_string())?;
            if b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f {
                return Err("forbidden character in URL path segment".to_string());
            }
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in URL path segment".to_string())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn err_json(msg: &str) -> String {
    format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(msg))
}

#[derive(Debug, Clone)]
enum JsonVal {
    Str(String),
    U64(u64),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonVal::U64(n) => Some(*n),
            _ => None,
        }
    }
}

/// Strict flat JSON object parser (string & unsigned integer values only, rejects duplicate keys
/// and trailing garbage — zero external dependencies).
fn parse_flat_json_object(body: &[u8]) -> Result<BTreeMap<String, JsonVal>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "JSON body must be valid UTF-8".to_string())?;
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let skip_ws = |p: &mut usize| {
        while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
    };
    let parse_str = |p: &mut usize| -> Result<String, String> {
        if *p >= bytes.len() || bytes[*p] != b'"' {
            return Err("expected JSON string".to_string());
        }
        *p += 1;
        let mut out = String::new();
        while *p < bytes.len() {
            let b = bytes[*p];
            if b == b'"' {
                *p += 1;
                return Ok(out);
            }
            if b == b'\\' {
                *p += 1;
                if *p >= bytes.len() {
                    return Err("unterminated JSON escape".to_string());
                }
                let esc = bytes[*p];
                *p += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err("unsupported JSON escape".to_string()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            } else if b < 0x80 {
                out.push(b as char);
                *p += 1;
            } else {
                let ch = text[*p..].chars().next().ok_or("unexpected EOF")?;
                out.push(ch);
                *p += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    };

    skip_ws(&mut pos);
    if pos >= bytes.len() || bytes[pos] != b'{' {
        return Err("JSON body must be an object".to_string());
    }
    pos += 1;
    let mut map = BTreeMap::new();
    skip_ws(&mut pos);
    if pos < bytes.len() && bytes[pos] == b'}' {
        pos += 1;
        skip_ws(&mut pos);
        if pos != bytes.len() {
            return Err("trailing characters after JSON object".to_string());
        }
        return Ok(map);
    }
    loop {
        skip_ws(&mut pos);
        let key = parse_str(&mut pos)?;
        skip_ws(&mut pos);
        if pos >= bytes.len() || bytes[pos] != b':' {
            return Err("expected ':' after JSON key".to_string());
        }
        pos += 1;
        skip_ws(&mut pos);
        if pos >= bytes.len() {
            return Err("unexpected EOF in JSON value".to_string());
        }
        let val = if bytes[pos] == b'"' {
            JsonVal::Str(parse_str(&mut pos)?)
        } else if bytes[pos].is_ascii_digit() {
            let start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            let num_str = &text[start..pos];
            if num_str.len() > 1 && num_str.starts_with('0') {
                return Err("leading zero in JSON integer".to_string());
            }
            let n: u64 = num_str
                .parse()
                .map_err(|_| "unsigned integer out of u64 range".to_string())?;
            JsonVal::U64(n)
        } else {
            return Err("JSON value must be a string or unsigned integer".to_string());
        };
        if map.insert(key, val).is_some() {
            return Err("duplicate JSON object key rejected".to_string());
        }
        skip_ws(&mut pos);
        if pos >= bytes.len() {
            return Err("unterminated JSON object".to_string());
        }
        match bytes[pos] {
            b',' => pos += 1,
            b'}' => {
                pos += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in JSON object".to_string()),
        }
    }
    skip_ws(&mut pos);
    if pos != bytes.len() {
        return Err("trailing characters after JSON object".to_string());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_no_len_leak_handles_equal_and_mismatched_lengths() {
        assert!(ct_eq_no_len_leak(b"secret-token-123", b"secret-token-123"));
        assert!(ct_eq_no_len_leak(b"", b""));
        assert!(!ct_eq_no_len_leak(b"secret-token-123", b"secret-token-124"));
        assert!(!ct_eq_no_len_leak(b"secret", b"secret-token-123"));
        assert!(!ct_eq_no_len_leak(b"secret-token-123", b"secret"));
        assert!(!ct_eq_no_len_leak(b"", b"x"));
    }

    #[test]
    fn slowloris_stalled_client_cannot_block_health_and_total_deadline_fires() {
        let srv = ForumRelayServer::spawn(ForumRelayConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            allow_non_loopback: false,
            data_dir: None,
            admin_token: Some("test-admin-token".to_string()),
            max_rooms: 16,
            min_l1_age_blocks: 0,
        })
        .expect("spawn forum relay");

        // 1. Open a stalled Slowloris client that sends partial headers and holds the socket open.
        let mut slow = TcpStream::connect(srv.addr()).expect("connect slow");
        slow.write_all(b"GET /health HTTP/1.1\r\nHost: slowloris")
            .expect("write partial");
        slow.flush().expect("flush partial");

        // 2. Concurrent legitimate /health request MUST return 200 OK immediately (< 1s).
        let started = Instant::now();
        let mut fast = TcpStream::connect(srv.addr()).expect("connect fast");
        fast.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        fast.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write fast");
        let mut resp = String::new();
        fast.read_to_string(&mut resp).expect("read fast resp");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK while slow client stalled, got: {resp}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "concurrent /health was delayed by Slowloris client: {:?}",
            started.elapsed()
        );
        drop(slow);
        srv.shutdown();

        // 3. Direct total-deadline enforcement test: trickling 1 byte every 50ms MUST still
        //    expire under a 200ms total read deadline (no per-syscall reset bypass).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let trickle_thread = thread::spawn(move || {
            if let Ok(mut client) = TcpStream::connect(addr) {
                for _ in 0..20 {
                    if client.write_all(b"X").is_err() {
                        break;
                    }
                    let _ = client.flush();
                    thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let (mut server_stream, _) = listener.accept().unwrap();
        let t0 = Instant::now();
        let err = match read_http_request(&mut server_stream, Duration::from_millis(200)) {
            Ok(_) => panic!("trickling client must hit total read deadline"),
            Err(e) => e,
        };
        assert_eq!(err.0, 408, "expected 408 Request Timeout, got: {err:?}");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "total read deadline took too long: {:?}",
            t0.elapsed()
        );
        drop(server_stream);
        let _ = trickle_thread.join();
    }

    #[test]
    fn linger_drain_enforces_cumulative_deadline_under_trickle() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let trickle_client = thread::spawn(move || {
            if let Ok(mut client) = TcpStream::connect(addr) {
                for _ in 0..40 {
                    if client.write_all(b"Z").is_err() {
                        break;
                    }
                    let _ = client.flush();
                    thread::sleep(Duration::from_millis(15));
                }
            }
        });
        let (mut server_stream, _) = listener.accept().unwrap();
        let t0 = Instant::now();
        write_json_response(&mut server_stream, 400, r#"{"ok":false}"#)
            .expect("write_json_response must succeed");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(250),
            "write_json_response lingered too long under trickle peer: {:?}",
            elapsed
        );
        drop(server_stream);
        let _ = trickle_client.join();
    }
}

