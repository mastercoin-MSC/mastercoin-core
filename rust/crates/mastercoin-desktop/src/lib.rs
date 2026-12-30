//! Zero-dependency standalone desktop shell for Mastercoin Core.
//!
//! Unifies three local Mastercoin daemons into a single loopback-only modern desktop web UI:
//! - L1 Mastercoin (`mastercoin-proxy` / read-only `omnicored` JSON-RPC)
//! - Phase 4 Shielded Layer (`mastercoin-shielded-wallet` with server-side Bearer token)
//! - Commerce & Gasless Swap (`mastercoin-sponsor` fee relay, 128-bit MetaDEx quotes, 2-of-3 escrow)
//!
//! Security invariants:
//! - Refuses non-loopback `--listen` and non-loopback backend addresses so Bearer tokens
//!   and RPC credentials never leave localhost.
//! - Enforces a strict 64 KiB HTTP request body cap and read/write socket timeouts.
//! - Keeps daemon auth secrets server-side in memory; browser UI never receives raw tokens.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_escrow::{
    export_passport_bundle_json, ingest_bundle_or_artifact_json, load_or_new_mirror_cursors,
    load_or_new_wot_graph, random_trade_nonce, save_mirror_cursors, save_wot_graph,
    sync_mirrors_into_graph, AnonymousReview, AttestationKind, BlindReviewToken,
    BlindedTradeProof, IdentityCard, MirrorCursorBook, PrivateEscrowSession, ReceiptOutcome,
    WotAttestation, WotGraph, WotMirrorClient, WotRole, MAX_TRACKED_MIRRORS,
};
use mastercoin_swap::easy_exchange::{
    plan_easy_exchange, EasyExchangeRequest, ExchangePreset, DEFAULT_MAX_PRIVACY_OVERHEAD_BPS,
    MAX_BATCH_PARTICIPANTS, MAX_L1_FEE_RATE_SAT_VB,
};
use mastercoin_swap::pay_intent::{NetworkClass, PaymentRail};
use mastercoin_wire::address::Network;
use mastercoin_wire::hex;

pub mod batcher;
pub mod commerce;
pub mod hw;
pub mod stealth_comm;
pub mod supervisor;
pub mod swap_bridge;
pub mod ux;
use crate::hw::{
    build_class_c_simple_send_psbt, enumerate_hwi_devices, hwi_get_descriptors, hwi_sign_psbt,
    inspect_psbt_base64, ClassCPsbtBuildRequest, WatchOnlyStore, WatchOnlyWallet,
};
use crate::ux::{
    audit_qsb_wizard_bundle, compute_estimate, encode_b64_standard, extract_json_str,
    parse_and_validate_hors_indices, parse_contact_json, parse_estimate_json, ContactBook,
};

const UI_INDEX_HTML: &str = include_str!("../ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../ui/styles.css");
const UI_APP_JS: &str = include_str!("../ui/app.js");

const MAX_HTTP_BODY_BYTES: usize = 65_536;
const BACKEND_TIMEOUT_SECS: u64 = 15;

/// Runtime configuration for `mastercoin-desktop`.
#[derive(Debug, Clone)]
pub struct DesktopConfig {
    pub listen_addr: SocketAddr,
    pub network: String,
    pub proxy_addr: SocketAddr,
    pub proxy_api_key: Option<String>,
    pub shielded_addr: SocketAddr,
    pub shielded_token_hex: Option<String>,
    pub shielded_wallet_file: Option<PathBuf>,
    pub shielded_wallet_passphrase: Option<String>,
    pub pool_addr: String,
    pub sponsor_addr: SocketAddr,
    pub batcher_addr: SocketAddr,
    pub batcher_admin_token: Option<String>,
    pub socks5_proxy: Option<SocketAddr>,
    pub wot_store_path: Option<PathBuf>,
    pub wot_cursors_path: Option<PathBuf>,
    pub wot_mirrors: Vec<String>,
    pub qsb_rpc_addr: Option<SocketAddr>,
    pub qsb_rpc_wallet: Option<String>,
    pub qsb_rpc_user: Option<String>,
    pub qsb_rpc_pass: Option<String>,
    pub swap_journal_dir: Option<PathBuf>,
    pub initial_uri: Option<String>,
    pub app_window_mode: bool,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".parse().unwrap(),
            network: "mainnet".to_string(),
            proxy_addr: "127.0.0.1:8338".parse().unwrap(),
            proxy_api_key: None,
            shielded_addr: "127.0.0.1:18710".parse().unwrap(),
            shielded_token_hex: None,
            shielded_wallet_file: None,
            shielded_wallet_passphrase: None,
            pool_addr: "127.0.0.1:18700".to_string(),
            sponsor_addr: "127.0.0.1:8090".parse().unwrap(),
            batcher_addr: "127.0.0.1:18900".parse().unwrap(),
            batcher_admin_token: None,
            socks5_proxy: None,
            wot_store_path: None,
            wot_cursors_path: None,
            wot_mirrors: Vec::new(),
            qsb_rpc_addr: None,
            qsb_rpc_wallet: None,
            qsb_rpc_user: None,
            qsb_rpc_pass: None,
            swap_journal_dir: None,
            initial_uri: None,
            app_window_mode: false,
        }
    }
}

/// Validates a CLI/OS-protocol launch URI (`mastercoin:` or `bitcoin:`) strictly.
pub fn validate_launch_uri(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--uri cannot be empty".to_string());
    }
    if trimmed.len() > 2048 {
        return Err("--uri exceeds 2048 byte limit".to_string());
    }
    if trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err("--uri contains forbidden ASCII control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("mastercoin:") && !lower.starts_with("bitcoin:") {
        return Err("--uri must start with mastercoin: or bitcoin:".to_string());
    }
    Ok(trimmed.to_string())
}

/// Returns true iff `addr` is strictly a loopback IP (`127.0.0.0/8` or `::1`).
pub fn is_loopback_addr(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

impl DesktopConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !is_loopback_addr(&self.listen_addr) {
            return Err(format!(
                "refusing non-loopback --listen address {} (use 127.0.0.1 or [::1])",
                self.listen_addr
            ));
        }
        normalize_desktop_network(&self.network)?;
        if !is_loopback_addr(&self.proxy_addr) {
            return Err(format!(
                "refusing non-loopback --proxy-addr {}",
                self.proxy_addr
            ));
        }
        if !is_loopback_addr(&self.shielded_addr) {
            return Err(format!(
                "refusing non-loopback --shielded-addr {}",
                self.shielded_addr
            ));
        }
        if !is_loopback_addr(&self.sponsor_addr) {
            return Err(format!(
                "refusing non-loopback --sponsor-addr {}",
                self.sponsor_addr
            ));
        }
        if !is_loopback_addr(&self.batcher_addr) {
            return Err(format!(
                "refusing non-loopback --batcher-addr {}",
                self.batcher_addr
            ));
        }
        if let Some(socks5) = self.socks5_proxy {
            if !is_loopback_addr(&socks5) {
                return Err(format!("refusing non-loopback --socks5 {}", socks5));
            }
        }
        if let Some(qsb_rpc) = self.qsb_rpc_addr {
            if !is_loopback_addr(&qsb_rpc) {
                return Err(format!(
                    "refusing non-loopback --qsb-rpc-addr {}",
                    qsb_rpc
                ));
            }
        }
        if self.wot_mirrors.len() > MAX_TRACKED_MIRRORS {
            return Err(format!(
                "--wot-mirrors count {} exceeds {} cap",
                self.wot_mirrors.len(),
                MAX_TRACKED_MIRRORS
            ));
        }
        if let (Some(store_p), Some(cur_p)) = (&self.wot_store_path, &self.wot_cursors_path) {
            if store_p == cur_p {
                return Err(
                    "--wot-store and --wot-cursors must point to different files".to_string(),
                );
            }
        }
        for m in &self.wot_mirrors {
            WotMirrorClient::new(m, self.socks5_proxy)
                .map_err(|e| format!("invalid --wot-mirrors entry '{}': {}", m, e))?;
        }
        if let Some(ref raw_uri) = self.initial_uri {
            validate_launch_uri(raw_uri)?;
        }
        Ok(())
    }
}

struct WotSharedState {
    graph: Mutex<WotGraph>,
    cursors: Mutex<MirrorCursorBook>,
    sync_lock: Mutex<()>,
}

fn zeroize_string(s: &mut String) {
    // SAFETY: writing ASCII zeroes preserves valid UTF-8 and scrubs backing bytes in place.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

/// RAII wrapper that scrubs sensitive UTF-8 buffers on drop (including early `?` returns
/// and panic unwinds).
struct ZeroizingString(String);

impl ZeroizingString {
    fn new(s: String) -> Self {
        Self(s)
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn into_inner_unchecked(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl std::ops::Deref for ZeroizingString {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

/// MSC-MED-08: RAII atomic backup guard for overwriting an existing wallet file.
/// Moves an existing wallet aside to a `0600` sibling `.bak` via atomic `fs::rename`,
/// restores it automatically on `Drop` unless `commit()` is called, and deletes `.bak`
/// only after the replacement wallet is confirmed ready.
struct WalletBackupGuard {
    wallet_path: PathBuf,
    backup_path: Option<PathBuf>,
    committed: bool,
}

impl WalletBackupGuard {
    fn stage(wallet_path: &std::path::Path) -> Result<Self, String> {
        if wallet_path.is_file() {
            let mut os = wallet_path.as_os_str().to_os_string();
            os.push(".bak");
            let bak = PathBuf::from(os);
            std::fs::rename(wallet_path, &bak)
                .map_err(|e| format!("failed to back up existing wallet: {}", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) =
                    std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600))
                {
                    let _ = std::fs::rename(&bak, wallet_path);
                    return Err(format!("failed to secure wallet backup permissions: {}", e));
                }
            }
            Ok(Self {
                wallet_path: wallet_path.to_path_buf(),
                backup_path: Some(bak),
                committed: false,
            })
        } else {
            Ok(Self {
                wallet_path: wallet_path.to_path_buf(),
                backup_path: None,
                committed: false,
            })
        }
    }

    fn commit(&mut self) {
        self.committed = true;
        if let Some(ref bak) = self.backup_path {
            let _ = std::fs::remove_file(bak);
        }
    }
}

impl Drop for WalletBackupGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(ref bak) = self.backup_path {
            if bak.exists() {
                let _ = std::fs::remove_file(&self.wallet_path);
                let _ = std::fs::rename(bak, &self.wallet_path);
            }
        } else {
            let _ = std::fs::remove_file(&self.wallet_path);
        }
    }
}

struct WalletRuntime {
    child: Option<Child>,
    child_using_tor: bool,
    token_hex: Option<String>,
    wallet_file: Option<PathBuf>,
    managed_tor: Option<crate::supervisor::ManagedTor>,
    socks5_override: Option<SocketAddr>,
}

impl WalletRuntime {
    fn new() -> Self {
        Self {
            child: None,
            child_using_tor: false,
            token_hex: None,
            wallet_file: None,
            managed_tor: None,
            socks5_override: None,
        }
    }

    fn stop_wallet(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child_using_tor = false;
        if let Some(mut tok) = self.token_hex.take() {
            zeroize_string(&mut tok);
        }
    }

    fn stop_all(&mut self) {
        self.stop_wallet();
        if let Some(mut tor) = self.managed_tor.take() {
            tor.stop();
        }
    }

    fn is_child_alive(&mut self) -> bool {
        if let Some(ref mut child) = self.child {
            match child.try_wait() {
                Ok(None) => true,
                _ => {
                    self.child = None;
                    self.token_hex = None;
                    false
                }
            }
        } else {
            false
        }
    }
}

impl Drop for WalletRuntime {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Handle to a running `mastercoin-desktop` HTTP server.
pub struct RunningDesktopServer {
    pub listen_addr: SocketAddr,
    session_token: String,
    bootstrap_token: String,
    bootstrap_state: Arc<Mutex<Option<String>>>,
    shutdown: Arc<AtomicBool>,
    wallet_runtime: Arc<Mutex<WalletRuntime>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningDesktopServer {
    /// Per-launch 256-bit session token (MSC-HIGH-06). Browser clients obtain
    /// it as an HttpOnly cookie only by redeeming the single-use `bootstrap_url()`;
    /// tests and CLI tooling can present it via `X-Mastercoin-Session` or
    /// `Authorization: Bearer`.
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    /// Single-use 256-bit bootstrap token (distinct from `session_token`) that
    /// may be redeemed exactly once via `GET /?bootstrap=<token>` to mint the
    /// HttpOnly `mastercoin_session` cookie.
    pub fn bootstrap_token(&self) -> &str {
        &self.bootstrap_token
    }

    /// One-time loopback launcher URL that exchanges the single-use bootstrap
    /// token for an HttpOnly `SameSite=Strict` session cookie and redirects to `/`.
    pub fn bootstrap_url(&self) -> String {
        format!("http://{}/?bootstrap={}", self.listen_addr, self.bootstrap_token)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.listen_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Ok(mut guard) = self.bootstrap_state.lock() {
            if let Some(mut tok) = guard.take() {
                zeroize_string(&mut tok);
            }
        }
        if let Ok(mut rt) = self.wallet_runtime.lock() {
            rt.stop_all();
        }
    }
}

impl Drop for RunningDesktopServer {
    fn drop(&mut self) {
        self.stop();
        zeroize_string(&mut self.session_token);
        zeroize_string(&mut self.bootstrap_token);
    }
}

/// Spawns the loopback-only desktop shell server in a background thread.
pub fn spawn_desktop_server(cfg: DesktopConfig) -> Result<RunningDesktopServer, String> {
    cfg.validate()?;
    let listener = TcpListener::bind(cfg.listen_addr)
        .map_err(|e| format!("failed to bind {}: {}", cfg.listen_addr, e))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {}", e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {}", e))?;

    let initial_wot = match cfg.wot_store_path.as_deref() {
        Some(path) => load_or_new_wot_graph(path)
            .map_err(|e| format!("failed to load WOT store {}: {}", path.display(), e))?,
        None => WotGraph::new(),
    };
    let initial_cursors = match cfg.wot_cursors_path.as_deref() {
        Some(path) => load_or_new_mirror_cursors(path)
            .map_err(|e| format!("failed to load WOT cursors {}: {}", path.display(), e))?,
        None => MirrorCursorBook::new(),
    };
    // MSC-HIGH-06: per-launch 256-bit session token + distinct single-use
    // 256-bit bootstrap token required to mint the browser session cookie.
    let session_token = crate::supervisor::generate_random_hex_32()?;
    let bootstrap_token = crate::supervisor::generate_random_hex_32()?;
    let session_token_bg = Arc::new(session_token.clone());
    let bootstrap_state = Arc::new(Mutex::new(Some(bootstrap_token.clone())));
    let bootstrap_bg = Arc::clone(&bootstrap_state);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let shared_cfg = Arc::new(cfg);
    let shared_contacts = Arc::new(ContactBook::new());
    let shared_wot = Arc::new(WotSharedState {
        graph: Mutex::new(initial_wot),
        cursors: Mutex::new(initial_cursors),
        sync_lock: Mutex::new(()),
    });
    let shared_wallet = Arc::new(Mutex::new(WalletRuntime::new()));
    let wallet_bg = Arc::clone(&shared_wallet);
    let shared_watch_only = Arc::new(WatchOnlyStore::new());
    let initial_uri_norm = shared_cfg
        .initial_uri
        .as_deref()
        .and_then(|u| validate_launch_uri(u).ok());
    let shared_pending_uri = Arc::new(Mutex::new(initial_uri_norm));
    let shared_commerce = Arc::new(crate::commerce::CommerceHubState::new());

    let handle = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    // macOS/BSD inherit O_NONBLOCK from the listener; restore blocking mode
                    // so a request that arrives in pieces is waited for, not rejected.
                    let _ = stream.set_nonblocking(false);
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let token_conn = Arc::clone(&session_token_bg);
                    let bootstrap_conn = Arc::clone(&bootstrap_bg);
                    let cfg_conn = Arc::clone(&shared_cfg);
                    let contacts_conn = Arc::clone(&shared_contacts);
                    let wot_conn = Arc::clone(&shared_wot);
                    let wallet_conn = Arc::clone(&wallet_bg);
                    let watch_conn = Arc::clone(&shared_watch_only);
                    let pending_uri_conn = Arc::clone(&shared_pending_uri);
                    let commerce_conn = Arc::clone(&shared_commerce);
                    thread::spawn(move || {
                        let _ = handle_connection(
                            stream,
                            actual_addr,
                            &token_conn,
                            &bootstrap_conn,
                            &cfg_conn,
                            &contacts_conn,
                            &wot_conn,
                            &wallet_conn,
                            &watch_conn,
                            &pending_uri_conn,
                            &commerce_conn,
                        );
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    });

    Ok(RunningDesktopServer {
        listen_addr: actual_addr,
        session_token,
        bootstrap_token,
        bootstrap_state,
        shutdown,
        wallet_runtime: shared_wallet,
        handle: Some(handle),
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_connection(
    mut stream: TcpStream,
    listen_addr: SocketAddr,
    session_token: &str,
    bootstrap_token: &Mutex<Option<String>>,
    base_cfg: &DesktopConfig,
    contacts: &ContactBook,
    wot_state: &WotSharedState,
    wallet_rt: &Mutex<WalletRuntime>,
    watch_only: &WatchOnlyStore,
    pending_uri: &Mutex<Option<String>>,
    commerce_hub: &crate::commerce::CommerceHubState,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > crate::batcher::MAX_BATCHER_BODY_BYTES + 8192 {
            return write_json_error(&mut stream, 413, "request payload too large");
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let (
        method,
        target,
        content_length,
        host_hdr,
        origin_hdr,
        fetch_site_hdr,
        content_type_hdr,
        cookie_hdr,
        authorization_hdr,
        session_hdr,
    ) = {
        let header_str = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| "non-UTF8 HTTP headers".to_string())?;
        let mut lines = header_str.lines();
        let req_line = lines.next().ok_or("empty request")?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("/").to_string();

        let mut content_length = 0usize;
        let mut host_hdr: Option<String> = None;
        let mut origin_hdr: Option<String> = None;
        let mut fetch_site_hdr: Option<String> = None;
        let mut content_type_hdr: Option<String> = None;
        let mut cookie_hdr: Option<String> = None;
        let mut authorization_hdr: Option<String> = None;
        let mut session_hdr: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().unwrap_or(0);
                } else if key.eq_ignore_ascii_case("host") {
                    host_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("origin") {
                    origin_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("sec-fetch-site") {
                    fetch_site_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("cookie") {
                    cookie_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("authorization") {
                    authorization_hdr = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("x-mastercoin-session") {
                    session_hdr = Some(val.to_string());
                }
            }
        }
        (
            method,
            target,
            content_length,
            host_hdr,
            origin_hdr,
            fetch_site_hdr,
            content_type_hdr,
            cookie_hdr,
            authorization_hdr,
            session_hdr,
        )
    };
    let is_stealth_scan = target == "/api/v1/commerce/stealth/scan"
        || target.starts_with("/api/v1/commerce/stealth/scan?");
    let max_body = if target.starts_with("/api/v1/batcher/") {
        crate::batcher::MAX_BATCHER_BODY_BYTES
    } else if is_stealth_scan {
        crate::stealth_comm::MAX_STEALTH_SCAN_HTTP_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    if content_length > max_body {
        return write_json_error(
            &mut stream,
            413,
            if target.starts_with("/api/v1/batcher/") {
                "Content-Length exceeds 512 KiB batcher cap"
            } else if is_stealth_scan {
                "Content-Length exceeds 2.5 MiB stealth batch scan cap"
            } else {
                "Content-Length exceeds 64 KiB cap"
            },
        );
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = std::str::from_utf8(&buf[header_end..buf.len().min(header_end + content_length)])
        .unwrap_or("");

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };

    // Enforce anti-CSRF and anti-DNS-rebinding guards on all API routes and preflights.
    if method == "OPTIONS" {
        return write_json_error(&mut stream, 403, "cross-origin preflight not permitted");
    }
    // MSC-HIGH-06: Host is mandatory and pinned to the exact bound address
    // (loopback host AND the bound port) to defeat DNS-rebinding; a wildcard
    // localhost:* match is not sufficient.
    match host_hdr {
        Some(ref host) => {
            if !host_header_matches_listen(host, &listen_addr) {
                return write_json_error(&mut stream, 403, "Host header does not match listen address");
            }
        }
        None => {
            return write_json_error(&mut stream, 403, "missing Host header rejected");
        }
    }
    if path.starts_with("/api/") {
        if let Some(ref origin) = origin_hdr {
            if !origin_matches_listen(origin, &listen_addr) {
                return write_json_error(&mut stream, 403, "cross-origin request rejected");
            }
        }
        if let Some(ref site) = fetch_site_hdr {
            if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
                return write_json_error(&mut stream, 403, "cross-site request rejected");
            }
        }
        if method == "POST" {
            let is_json = content_type_hdr
                .as_deref()
                .map(|ct| {
                    ct.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                })
                .unwrap_or(false);
            if !is_json {
                return write_json_error(
                    &mut stream,
                    403,
                    "POST API endpoints require Content-Type: application/json",
                );
            }
        }
    }

    // MSC-HIGH-06: every /api/v1/* route requires the per-launch session
    // token (cookie, X-Mastercoin-Session, or Bearer), except the liveness
    // probe GET /api/v1/health.
    if path.starts_with("/api/v1/")
        && !(method == "GET" && path == "/api/v1/health")
        && !request_has_valid_session(
            cookie_hdr.as_deref(),
            authorization_hdr.as_deref(),
            session_hdr.as_deref(),
            session_token,
        )
    {
        return write_json_error(
            &mut stream,
            401,
            "missing or invalid desktop session token",
        );
    }

    let mut eff_cfg = base_cfg.clone();
    if let Ok(mut rt) = wallet_rt.lock() {
        let _ = rt.is_child_alive();
        if let Some(ref tok) = rt.token_hex {
            eff_cfg.shielded_token_hex = Some(tok.clone());
        }
        if let Some(socks) = rt.socks5_override {
            eff_cfg.socks5_proxy = Some(socks);
        }
        if let Some(ref wf) = rt.wallet_file {
            eff_cfg.shielded_wallet_file = Some(wf.clone());
        }
    }
    let cfg = &eff_cfg;

    match (method.as_str(), path) {
        ("GET", "/") | ("GET", "/index.html") => {
            // MSC-HIGH-06: never mint Set-Cookie unconditionally on GET /.
            // Only a valid, single-use `?bootstrap=<token>` exchange mints the
            // HttpOnly SameSite=Strict cookie (and immediately redirects to /
            // with Referrer-Policy: no-referrer so the one-time token leaves
            // the URL bar).
            match extract_bootstrap_param(query) {
                Err(_) => write_json_error(&mut stream, 401, "invalid desktop bootstrap parameter"),
                Ok(Some(candidate)) => {
                    if let Some(ref origin) = origin_hdr {
                        if !origin_matches_listen(origin, &listen_addr) {
                            return write_json_error(
                                &mut stream,
                                403,
                                "cross-origin bootstrap request rejected",
                            );
                        }
                    }
                    if let Some(ref site) = fetch_site_hdr {
                        if !site.eq_ignore_ascii_case("same-origin")
                            && !site.eq_ignore_ascii_case("none")
                        {
                            return write_json_error(
                                &mut stream,
                                403,
                                "cross-site bootstrap request rejected",
                            );
                        }
                    }
                    match consume_bootstrap_token(bootstrap_token, candidate) {
                        Ok(true) => {
                            let cookie = ZeroizingString::new(format!(
                                "mastercoin_session={}; HttpOnly; SameSite=Strict; Path=/",
                                session_token
                            ));
                            write_http_with_headers(
                                &mut stream,
                                303,
                                "text/plain; charset=utf-8",
                                b"Redirecting to Mastercoin Desktop...",
                                &[
                                    ("Location", "/"),
                                    ("Referrer-Policy", "no-referrer"),
                                    ("Set-Cookie", cookie.as_str()),
                                ],
                            )
                        }
                        Ok(false) => write_json_error(
                            &mut stream,
                            401,
                            "invalid or already-used desktop bootstrap token",
                        ),
                        Err(e) => write_json_error(&mut stream, 500, e),
                    }
                }
                Ok(None) => write_http(
                    &mut stream,
                    200,
                    "text/html; charset=utf-8",
                    UI_INDEX_HTML.as_bytes(),
                ),
            }
        }
        ("GET", "/styles.css") => {
            write_http(&mut stream, 200, "text/css; charset=utf-8", UI_STYLES_CSS.as_bytes())
        }
        ("GET", "/app.js") => write_http(
            &mut stream,
            200,
            "application/javascript; charset=utf-8",
            UI_APP_JS.as_bytes(),
        ),
        ("GET", "/api/v1/health") => handle_health(&mut stream, cfg),
        ("GET", "/api/v1/platform") => handle_platform(&mut stream, cfg, pending_uri),
        ("GET", "/api/v1/ui/pending-uri") => handle_pending_uri(&mut stream, pending_uri),

        // MetaWallet-style 1-click Shielded Wallet lifecycle & Auto-Tor controls
        ("GET", "/api/v1/wallet/setup") => handle_wallet_setup(&mut stream, cfg, wallet_rt),
        ("POST", "/api/v1/wallet/create") => handle_wallet_create(&mut stream, cfg, wallet_rt, body),
        ("POST", "/api/v1/wallet/unlock") => handle_wallet_unlock(&mut stream, cfg, wallet_rt, body),
        ("POST", "/api/v1/wallet/import") => handle_wallet_import(&mut stream, cfg, wallet_rt, body),
        ("POST", "/api/v1/wallet/lock") => handle_wallet_lock(&mut stream, cfg, wallet_rt),
        ("POST", "/api/v1/tor/enable") => handle_tor_enable(&mut stream, cfg, wallet_rt),

        // Hardware Wallets (Trezor, Ledger, Coldcard, BitBox02, Jade, Keystone, SeedSigner, Passport)
        // + Universal Air-Gapped BIP-174 PSBT + Watch-Only Descriptors
        ("GET", "/api/v1/hw/devices") => handle_hw_devices(&mut stream, cfg),
        ("POST", "/api/v1/hw/descriptors") => handle_hw_descriptors(&mut stream, cfg, body),
        ("POST", "/api/v1/hw/sign-psbt") => handle_hw_sign_psbt(&mut stream, cfg, body),
        ("POST", "/api/v1/hw/psbt/build") => handle_hw_psbt_build(&mut stream, cfg, body),
        ("POST", "/api/v1/hw/psbt/inspect") => handle_hw_psbt_inspect(&mut stream, body),
        ("GET", "/api/v1/hw/watch-only") => {
            let j = watch_only.to_json();
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/hw/watch-only") => handle_hw_watch_only_upsert(&mut stream, cfg, watch_only, body),
        ("POST", "/api/v1/hw/watch-only/delete") => {
            let id = extract_json_str(body, "id").unwrap_or_default();
            if id.is_empty() {
                write_json_error(&mut stream, 400, "missing watch-only wallet id")
            } else {
                watch_only.delete(&id);
                let j = watch_only.to_json();
                write_http(&mut stream, 200, "application/json", j.as_bytes())
            }
        }

        // Unified Contact Book (L1 + Shielded PQ + QSB rails per contact)
        ("GET", "/api/v1/contacts") => {
            let j = contacts.to_json();
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/contacts") => {
            let c = parse_contact_json(body);
            match contacts.upsert(c) {
                Ok(_) => {
                    let j = contacts.to_json();
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/contacts/delete") => {
            let id = extract_json_str(body, "id").unwrap_or_default();
            if id.is_empty() {
                write_json_error(&mut stream, 400, "missing contact id")
            } else {
                contacts.delete(&id);
                let j = contacts.to_json();
                write_http(&mut stream, 200, "application/json", j.as_bytes())
            }
        }

        // Live Pre-Send Security & Cost Receipt Estimator
        ("POST", "/api/v1/estimate") => {
            let req = parse_estimate_json(body);
            match compute_estimate(&req) {
                Ok(est) => {
                    let j = est.to_json();
                    write_http(&mut stream, 200, "application/json", j.as_bytes())
                }
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }

        // Universal Mastercoin Payment URI (mastercoin:) multi-rail parse & build
        ("POST", "/api/v1/uri/parse") => handle_uri_parse(&mut stream, cfg, body),
        ("POST", "/api/v1/uri/build") => handle_uri_build(&mut stream, cfg, body),

        // Easy, Lowest-Cost, Private-by-Default Cross-Chain Exchange Planner
        ("POST", "/api/v1/exchange/quote") => match handle_easy_exchange_quote(body, cfg) {
            Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },

        // Live Atomic Swap (BTC / Omni / Shielded <-> XMR) quote & journal status bridge
        ("POST", "/api/v1/swap/maker-quote") => {
            match crate::swap_bridge::handle_swap_maker_quote(body, cfg) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("GET", "/api/v1/swap/list") => match crate::swap_bridge::handle_swap_list(cfg) {
            Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
            Err(e) => write_json_error(&mut stream, 500, &e),
        },

        // Guided 4-Step Quantum-Safe (QSB) Spend Wizard bundle safety auditor
        ("POST", "/api/v1/qsb/wizard-audit") => {
            let provider = extract_json_str(body, "provider").unwrap_or_else(|| "colab".to_string());
            let bundle_json = extract_json_str(body, "bundle_json").unwrap_or_default();
            match audit_qsb_wizard_bundle(&bundle_json, &provider) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }

        // Live 1-Click Quantum-Safe Bitcoin (QSB L1) wallet RPC bridge (loopback-only)
        ("GET", "/api/v1/qsb/status") => handle_qsb_status(&mut stream, cfg),
        ("POST", "/api/v1/qsb/create") => handle_qsb_create(&mut stream, cfg),
        ("POST", "/api/v1/qsb/fund") => handle_qsb_fund(&mut stream, cfg, body),
        ("POST", "/api/v1/qsb/export-grind") => handle_qsb_export_grind(&mut stream, cfg, body),
        ("POST", "/api/v1/qsb/spend") => handle_qsb_spend(&mut stream, cfg, body),
        ("POST", "/api/v1/qsb/backup") => handle_qsb_backup(&mut stream, cfg, body),

        // L1 Mastercoin read-only proxy bridge
        ("POST", "/api/v1/l1/rpc") => handle_l1_rpc(&mut stream, cfg, body),

        // Phase 4 Shielded Wallet daemon bridge (token kept server-side; universal msc1... + epoch batching + PQ subaddresses)
        ("GET", "/api/v1/shielded/status") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/status", None)
        }
        ("GET", "/api/v1/shielded/address") => handle_shielded_address(&mut stream, cfg),
        ("POST", "/api/v1/shielded/subaddress") => match validate_subaddress_body(body) {
            Ok(norm) => proxy_shielded(&mut stream, cfg, "POST", "/wallet/subaddress", Some(&norm)),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("GET", "/api/v1/shielded/subaddresses") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/subaddresses", None)
        }
        ("GET", "/api/v1/shielded/balance") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/balance", None)
        }
        ("POST", "/api/v1/shielded/sync") => {
            proxy_shielded(&mut stream, cfg, "POST", "/wallet/sync", Some("{}"))
        }
        ("POST", "/api/v1/shielded/send") => {
            match normalize_shielded_send_body_for_network(body, &cfg.network) {
                Ok(patched) => {
                    proxy_shielded(&mut stream, cfg, "POST", "/wallet/send", Some(&patched))
                }
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/shielded/cover") => match validate_cover_body(body) {
            Ok(norm) => proxy_shielded(&mut stream, cfg, "POST", "/wallet/cover", Some(&norm)),
            Err(e) => write_json_error(&mut stream, 400, &e),
        },
        ("GET", "/api/v1/shielded/audit-key") => {
            proxy_shielded(&mut stream, cfg, "GET", "/wallet/audit-key", None)
        }
        ("POST", "/api/v1/shielded/backup") => handle_shielded_backup(&mut stream, cfg, body),
        ("POST", "/api/v1/shielded/export-seed") => {
            handle_shielded_export_seed(&mut stream, cfg, body)
        }
        ("POST", "/api/v1/shielded/restore") => handle_shielded_restore(&mut stream, cfg, body),

        // Private-by-default Commerce, Ephemeral 2-of-3 Escrow & Private Web of Trust
        ("POST", "/api/v1/commerce/private-escrow") => handle_private_escrow(&mut stream, body),
        ("GET", "/api/v1/commerce/wot/summary") => {
            let j = match lock_wot(&wot_state.graph) {
                Ok(guard) => guard.summary_json(),
                Err(e) => return write_json_error(&mut stream, 500, &e),
            };
            write_http(&mut stream, 200, "application/json", j.as_bytes())
        }
        ("POST", "/api/v1/commerce/wot/seed") => {
            handle_wot_seed(&mut stream, cfg, &wot_state.graph, body)
        }
        ("POST", "/api/v1/commerce/wot/evaluate") => {
            handle_wot_evaluate(&mut stream, &wot_state.graph, body)
        }
        ("POST", "/api/v1/commerce/wot/export-passport") => {
            handle_wot_export_passport(&mut stream, &wot_state.graph, body)
        }
        ("POST", "/api/v1/commerce/wot/ingest") => {
            handle_wot_ingest(&mut stream, cfg, &wot_state.graph, body)
        }
        ("GET", "/api/v1/commerce/wot/mirrors") => handle_wot_mirrors(&mut stream, cfg, wot_state),
        ("POST", "/api/v1/commerce/wot/mirror-sync") => {
            handle_wot_mirror_sync(&mut stream, cfg, wot_state, body)
        }

        // Trust-Adaptive 1-Tap Checkout, Zero-Gas Router, POS Mode, Order Hub, E2EE Chat,
        // Selective-Disclosure Receipts, 45-Min Undo Window, & CPA-Safe CSV Export
        ("POST", "/api/v1/commerce/checkout/evaluate") => {
            let res = match lock_wot(&wot_state.graph) {
                Ok(guard) => crate::commerce::handle_commerce_checkout_evaluate(body, &guard),
                Err(e) => return write_json_error(&mut stream, 500, &e),
            };
            match res {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/pos/invoice") => {
            match crate::commerce::handle_commerce_pos_invoice(body, &cfg.network) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("GET", "/api/v1/commerce/orders") => {
            match crate::commerce::handle_commerce_orders_list(commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 500, &e),
            }
        }
        ("POST", "/api/v1/commerce/orders/create") => {
            match crate::commerce::handle_commerce_orders_create(body, commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/orders/confirm-funding") => {
            match crate::commerce::handle_commerce_orders_confirm_funding(body, commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/orders/undo") => {
            match crate::commerce::handle_commerce_orders_undo(body, commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/orders/status") => {
            match crate::commerce::handle_commerce_orders_status(body, commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/orders/chat") => {
            match crate::commerce::handle_commerce_orders_chat(body, commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/orders/receipt-proof") => {
            match crate::commerce::handle_commerce_orders_receipt_proof(body, commerce_hub) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("GET", "/api/v1/commerce/orders/csv") => {
            match commerce_hub.export_orders_csv(crate::commerce::current_unix_secs()) {
                Ok(csv) => write_http_with_headers(
                    &mut stream,
                    200,
                    "text/csv; charset=utf-8",
                    csv.as_bytes(),
                    &[(
                        "Content-Disposition",
                        "attachment; filename=\"mastercoin-orders.csv\"",
                    )],
                ),
                Err(e) => write_json_error(&mut stream, 500, &e),
            }
        }

        // Wallet-Key-Native Hybrid Post-Quantum Stealth Messaging (MSCM1) & 3-Axis Privacy Dial
        ("POST", "/api/v1/commerce/stealth/seal") => {
            match crate::stealth_comm::handle_stealth_comm_seal(body) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/stealth/scan") => {
            match crate::stealth_comm::handle_stealth_comm_scan(body) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/stealth/audit-open") => {
            match crate::stealth_comm::handle_stealth_comm_audit_open(body) {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/api/v1/commerce/privacy-dial/preview") => {
            let res = match lock_wot(&wot_state.graph) {
                Ok(guard) => crate::stealth_comm::handle_privacy_dial_preview(body, &guard),
                Err(e) => return write_json_error(&mut stream, 500, &e),
            };
            match res {
                Ok(j) => write_http(&mut stream, 200, "application/json", j.as_bytes()),
                Err(e) => write_json_error(&mut stream, 400, &e),
            }
        }

        // Transparent L1 Sponsor & MetaDEx bridge (opt-in fallback)
        ("GET", "/api/v1/commerce/status") => {
            proxy_sponsor(&mut stream, cfg, "GET", "/api/v1/status", None)
        }
        ("GET", "/api/v1/commerce/quote") => {
            if query.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return write_json_error(&mut stream, 400, "invalid query string");
            }
            let full = if query.is_empty() {
                "/api/v1/dex/quote".to_string()
            } else {
                format!("/api/v1/dex/quote?{}", query)
            };
            proxy_sponsor(&mut stream, cfg, "GET", &full, None)
        }
        ("GET", "/api/v1/commerce/operator-bond") => {
            if query.bytes().any(|b| b <= b' ' || b >= 0x7f) {
                return write_json_error(&mut stream, 400, "invalid query string");
            }
            let full = if query.is_empty() {
                "/api/v1/operator/bond".to_string()
            } else {
                format!("/api/v1/operator/bond?{}", query)
            };
            proxy_sponsor(&mut stream, cfg, "GET", &full, None)
        }
        ("GET", "/api/v1/commerce/balance") => {
            if query.bytes().any(|b| b <= b' ' || b >= 0x7f) {
                return write_json_error(&mut stream, 400, "invalid query string");
            }
            let full = if query.is_empty() {
                "/api/v1/balance".to_string()
            } else {
                format!("/api/v1/balance?{}", query)
            };
            proxy_sponsor(&mut stream, cfg, "GET", &full, None)
        }
        ("POST", "/api/v1/commerce/escrow-draft") => {
            proxy_sponsor(&mut stream, cfg, "POST", "/api/v1/escrow/draft", Some(body))
        }
        (m, p) if p.starts_with("/api/v1/batcher/") => {
            crate::batcher::handle_batcher_route(&mut stream, cfg, m, p, body)
        }
        _ => write_json_error(&mut stream, 404, "not found"),
    }
}

fn canonical_configured_mirrors(cfg: &DesktopConfig) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for m in &cfg.wot_mirrors {
        let key = match WotMirrorClient::new(m, cfg.socks5_proxy) {
            Ok(c) => c.canonical_key(),
            Err(_) => m.trim().to_ascii_lowercase(),
        };
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

fn handle_platform(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    pending_uri: &Mutex<Option<String>>,
) -> Result<(), String> {
    let has_pending = pending_uri
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    let json = format!(
        "{{\"ok\":true,\"os\":\"{}\",\"arch\":\"{}\",\"app_window_mode\":{},\"uri_scheme_supported\":true,\"secure_clipboard_ttl_s\":60,\"has_pending_uri\":{}}}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg.app_window_mode,
        has_pending
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_pending_uri(
    stream: &mut TcpStream,
    pending_uri: &Mutex<Option<String>>,
) -> Result<(), String> {
    let taken = match pending_uri.lock() {
        Ok(mut g) => g.take(),
        Err(_) => return write_json_error(stream, 500, "pending URI lock poisoned"),
    };
    let json = match taken {
        Some(u) => format!("{{\"ok\":true,\"uri\":\"{}\"}}", crate::ux::escape_json(&u)),
        None => "{\"ok\":true,\"uri\":null}".to_string(),
    };
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_health(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    let proxy_up = probe_tcp(cfg.proxy_addr);
    let shielded_up = probe_tcp(cfg.shielded_addr);
    let sponsor_up = probe_tcp(cfg.sponsor_addr);
    let batcher_up = probe_tcp(cfg.batcher_addr);
    let (socks_configured, socks_addr_str, socks_up) = match cfg.socks5_proxy {
        Some(a) => (true, a.to_string(), probe_tcp(a)),
        None => (false, String::new(), false),
    };
    let (qsb_configured, qsb_addr_str, qsb_up) = match cfg.qsb_rpc_addr {
        Some(a) => (true, a.to_string(), probe_tcp(a)),
        None => (false, String::new(), false),
    };
    let wot_mirror_count = canonical_configured_mirrors(cfg).len();

    let json = format!(
        concat!(
            "{{\"ok\":true,\"desktop_version\":\"0.1.0\",",
            "\"network\":\"{}\",",
            "\"commerce_default_privacy\":\"shielded_pq_epoch_batched\",",
            "\"services\":{{",
            "\"proxy\":{{\"addr\":\"{}\",\"reachable\":{}}},",
            "\"shielded_wallet\":{{\"addr\":\"{}\",\"reachable\":{},\"token_configured\":{}}},",
            "\"sponsor\":{{\"addr\":\"{}\",\"reachable\":{}}},",
            "\"batcher\":{{\"addr\":\"{}\",\"reachable\":{},\"admin_configured\":{}}},",
            "\"qsb_wallet\":{{\"configured\":{},\"addr\":\"{}\",\"reachable\":{}}},",
            "\"tor_socks5\":{{\"configured\":{},\"addr\":\"{}\",\"reachable\":{}}},",
            "\"wot_mirrors\":{{\"configured\":{},\"tor_socks5_ready\":{}}}",
            "}}}}"
        ),
        crate::ux::escape_json(&cfg.network),
        cfg.proxy_addr,
        proxy_up,
        cfg.shielded_addr,
        shielded_up,
        cfg.shielded_token_hex.is_some(),
        cfg.sponsor_addr,
        sponsor_up,
        cfg.batcher_addr,
        batcher_up,
        cfg.batcher_admin_token.is_some(),
        qsb_configured,
        qsb_addr_str,
        qsb_up,
        socks_configured,
        socks_addr_str,
        socks_up,
        wot_mirror_count,
        socks_configured && socks_up,
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn resolve_desktop_wallet_path(cfg: &DesktopConfig) -> Result<PathBuf, String> {
    if let Some(ref p) = cfg.shielded_wallet_file {
        Ok(p.clone())
    } else {
        crate::supervisor::default_wallet_file_path(&cfg.network)
    }
}

fn wait_for_shielded_child(
    child: &mut Child,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if probe_tcp(addr) {
            return Ok(());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr_msg = String::new();
                if let Some(mut err_pipe) = child.stderr.take() {
                    let _ = err_pipe.read_to_string(&mut stderr_msg);
                }
                let lower = stderr_msg.to_ascii_lowercase();
                if lower.contains("mac")
                    || lower.contains("passphrase")
                    || lower.contains("decrypt")
                    || lower.contains("error loading encrypted wallet")
                {
                    return Err("WRONG_PASSWORD".to_string());
                }
                return Err(format!("wallet process exited early ({})", status));
            }
            Ok(None) => {}
            Err(e) => return Err(format!("failed checking wallet process: {}", e)),
        }
        thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err("shielded wallet daemon did not start listening in time".to_string())
}

fn handle_wallet_setup(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wallet_rt: &Mutex<WalletRuntime>,
) -> Result<(), String> {
    let wallet_path = resolve_desktop_wallet_path(cfg).ok();
    let wallet_file_str = wallet_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let wallet_file_exists = wallet_path.as_ref().map(|p| p.is_file()).unwrap_or(false);
    let binary_available =
        crate::supervisor::find_sibling_binary("mastercoin-shielded-wallet").is_some();
    let shielded_reachable = probe_tcp(cfg.shielded_addr);
    let token_ready = cfg.shielded_token_hex.is_some();
    let managed_by_ui = wallet_rt
        .lock()
        .map(|mut rt| rt.is_child_alive())
        .unwrap_or(false);

    let state = if shielded_reachable && token_ready {
        "ready"
    } else if wallet_file_exists {
        "locked"
    } else {
        "needs_setup"
    };

    let (tor_configured, tor_addr, tor_active) = match cfg.socks5_proxy {
        Some(a) => (true, a.to_string(), probe_tcp(a)),
        None => (false, String::new(), false),
    };
    let (tor_detected_addr, tor_detected_kind) = match crate::supervisor::detect_local_tor_socks5() {
        Some((a, kind)) => (a.to_string(), kind.to_string()),
        None => (String::new(), String::new()),
    };
    let tor_binary_found = crate::supervisor::find_tor_binary().is_some();

    let json = format!(
        concat!(
            "{{\"ok\":true,",
            "\"network\":\"{}\",",
            "\"state\":\"{}\",",
            "\"managed_by_ui\":{},",
            "\"wallet_file\":\"{}\",",
            "\"wallet_file_exists\":{},",
            "\"binary_available\":{},",
            "\"shielded_reachable\":{},",
            "\"token_configured\":{},",
            "\"tor\":{{",
            "\"configured\":{},",
            "\"addr\":\"{}\",",
            "\"active\":{},",
            "\"detected_addr\":\"{}\",",
            "\"detected_kind\":\"{}\",",
            "\"binary_available\":{}",
            "}}}}"
        ),
        crate::ux::escape_json(&cfg.network),
        state,
        managed_by_ui,
        crate::ux::escape_json(&wallet_file_str),
        wallet_file_exists,
        binary_available,
        shielded_reachable,
        token_ready,
        tor_configured,
        crate::ux::escape_json(&tor_addr),
        tor_active,
        crate::ux::escape_json(&tor_detected_addr),
        crate::ux::escape_json(&tor_detected_kind),
        tor_binary_found,
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_wallet_create(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wallet_rt: &Mutex<WalletRuntime>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pass = match take_unique_str(&fields, "passphrase") {
        Ok(Some(p)) if p.len() >= 8 && p.len() <= 512 => ZeroizingString::new(p.to_string()),
        Ok(Some(_)) => {
            return write_json_error(stream, 400, "Password must be at least 8 characters.");
        }
        _ => return write_json_error(stream, 400, "Missing required 'passphrase'."),
    };
    let confirm_overwrite = fields
        .iter()
        .find(|f| f.key == "confirm_overwrite")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);

    let wallet_path = match resolve_desktop_wallet_path(cfg) {
        Ok(p) => p,
        Err(e) => return write_json_error(stream, 500, &e),
    };
    if wallet_path.is_file() && !confirm_overwrite {
        return write_json_error(
            stream,
            409,
            "A saved wallet already exists for this network. Unlock it instead, or confirm overwrite.",
        );
    }

    let mut rt = wallet_rt
        .lock()
        .map_err(|_| "wallet runtime lock poisoned".to_string())?;
    let ui_alive = rt.is_child_alive();
    if probe_tcp(cfg.shielded_addr) && !ui_alive {
        return write_json_error(
            stream,
            409,
            "Another shielded wallet daemon is already listening on this port.",
        );
    }
    // Generate the daemon Bearer token before stopping any running wallet or touching disk.
    let token_hex = match crate::supervisor::generate_random_hex_32() {
        Ok(tok) => ZeroizingString::new(tok),
        Err(e) => return write_json_error(stream, 500, &e),
    };
    rt.stop_wallet();
    let mut backup_guard = match WalletBackupGuard::stage(&wallet_path) {
        Ok(g) => g,
        Err(e) => return write_json_error(stream, 500, &e),
    };

    let effective_socks = rt.socks5_override.or(cfg.socks5_proxy);
    let mut child = match crate::supervisor::spawn_shielded_wallet_child(
        cfg.shielded_addr,
        &cfg.pool_addr,
        &token_hex,
        &cfg.network,
        &wallet_path,
        &pass,
        effective_socks,
    ) {
        Ok(c) => {
            drop(pass);
            c
        }
        Err(e) => {
            drop(pass);
            return write_json_error(stream, 500, &e);
        }
    };
    if let Err(e) = wait_for_shielded_child(&mut child, cfg.shielded_addr, Duration::from_secs(10))
    {
        let _ = child.kill();
        let _ = child.wait();
        return write_json_error(stream, 500, &e);
    }
    backup_guard.commit();

    // Export 24-word BIP-39 recovery phrase + recovery code once for onboarding backup.
    let auth_val = ZeroizingString::new(format!("Bearer {}", token_hex.as_str()));
    let headers = [("Authorization", auth_val.as_str())];
    let mut recovery_phrase = String::new();
    let mut recovery_code = String::new();
    let mut seed_fingerprint = String::new();
    if let Ok((200, seed_body)) = http_forward(
        cfg.shielded_addr,
        "POST",
        "/wallet/export-seed",
        &headers,
        Some(r#"{"confirm_reveal_secret":true}"#),
    ) {
        recovery_phrase = extract_json_str(&seed_body, "recovery_phrase").unwrap_or_default();
        recovery_code = extract_json_str(&seed_body, "recovery_code").unwrap_or_default();
        seed_fingerprint = extract_json_str(&seed_body, "seed_fingerprint").unwrap_or_default();
        if recovery_phrase.is_empty() {
            if let Some(sh) = extract_json_str(&seed_body, "seed_hex") {
                if let Ok(raw) = hex::decode(sh.trim()) {
                    if raw.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&raw);
                        recovery_phrase = mastercoin_wire::bip39::seed32_to_mnemonic24(&arr);
                    }
                }
            }
        }
    }

    rt.child = Some(child);
    rt.child_using_tor = effective_socks.is_some();
    rt.token_hex = Some(token_hex.into_inner_unchecked());
    rt.wallet_file = Some(wallet_path.clone());
    drop(rt);

    let json = format!(
        "{{\"ok\":true,\"state\":\"ready\",\"wallet_file\":\"{}\",\"recovery_phrase\":\"{}\",\"recovery_code\":\"{}\",\"seed_fingerprint\":\"{}\"}}",
        crate::ux::escape_json(&wallet_path.to_string_lossy()),
        crate::ux::escape_json(&recovery_phrase),
        crate::ux::escape_json(&recovery_code),
        crate::ux::escape_json(&seed_fingerprint),
    );
    zeroize_string(&mut recovery_phrase);
    zeroize_string(&mut recovery_code);
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_wallet_unlock(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wallet_rt: &Mutex<WalletRuntime>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let mut pass = match take_unique_str(&fields, "passphrase") {
        Ok(Some(p)) if !p.is_empty() && p.len() <= 512 => p.to_string(),
        _ => return write_json_error(stream, 400, "Please enter your wallet password."),
    };

    let wallet_path = match resolve_desktop_wallet_path(cfg) {
        Ok(p) => p,
        Err(e) => {
            zeroize_string(&mut pass);
            return write_json_error(stream, 500, &e);
        }
    };
    if !wallet_path.is_file() {
        zeroize_string(&mut pass);
        return write_json_error(
            stream,
            404,
            "No saved wallet found for this network — create or import one first.",
        );
    }

    let mut rt = wallet_rt
        .lock()
        .map_err(|_| "wallet runtime lock poisoned".to_string())?;
    let ui_alive = rt.is_child_alive();
    if probe_tcp(cfg.shielded_addr) {
        zeroize_string(&mut pass);
        if ui_alive || cfg.shielded_token_hex.is_some() {
            return write_json_error(
                stream,
                409,
                "Wallet is already unlocked — lock it first before unlocking again.",
            );
        }
        return write_json_error(
            stream,
            409,
            "Another shielded wallet daemon is already listening on this port.",
        );
    }

    let effective_socks = rt.socks5_override.or(cfg.socks5_proxy);
    let token_hex = crate::supervisor::generate_random_hex_32()?;
    let mut child = match crate::supervisor::spawn_shielded_wallet_child(
        cfg.shielded_addr,
        &cfg.pool_addr,
        &token_hex,
        &cfg.network,
        &wallet_path,
        &pass,
        effective_socks,
    ) {
        Ok(c) => {
            zeroize_string(&mut pass);
            c
        }
        Err(e) => {
            zeroize_string(&mut pass);
            return write_json_error(stream, 500, &e);
        }
    };
    if let Err(e) = wait_for_shielded_child(&mut child, cfg.shielded_addr, Duration::from_secs(10))
    {
        if e == "WRONG_PASSWORD" {
            return write_json_error(stream, 401, "Wrong password — could not unlock wallet.");
        }
        return write_json_error(stream, 500, &e);
    }

    rt.child = Some(child);
    rt.child_using_tor = effective_socks.is_some();
    rt.token_hex = Some(token_hex);
    rt.wallet_file = Some(wallet_path.clone());
    drop(rt);

    let json = format!(
        "{{\"ok\":true,\"state\":\"ready\",\"wallet_file\":\"{}\"}}",
        crate::ux::escape_json(&wallet_path.to_string_lossy())
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_wallet_import(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wallet_rt: &Mutex<WalletRuntime>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let local_pass = match take_unique_str(&fields, "passphrase") {
        Ok(Some(p)) if p.len() >= 8 && p.len() <= 512 => ZeroizingString::new(p.to_string()),
        Ok(Some(_)) => {
            return write_json_error(
                stream,
                400,
                "Local wallet password must be at least 8 characters.",
            );
        }
        _ => return write_json_error(stream, 400, "Missing required local 'passphrase'."),
    };
    let confirm_overwrite = fields
        .iter()
        .find(|f| f.key == "confirm_overwrite")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    let rec_phrase = match take_unique_str(&fields, "recovery_phrase") {
        Ok(v) => v
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(ZeroizingString::new),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let rec_code = match take_unique_str(&fields, "recovery_code") {
        Ok(v) => v
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(ZeroizingString::new),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let mcw_b64 = match take_unique_str(&fields, "mcw_base64") {
        Ok(v) => v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let mcw_pass = match take_unique_str(&fields, "mcw_passphrase") {
        Ok(Some(p)) if !p.is_empty() && p.len() <= 512 => ZeroizingString::new(p.to_string()),
        _ => ZeroizingString::new(local_pass.as_str().to_string()),
    };
    let sources = [rec_phrase.is_some(), rec_code.is_some(), mcw_b64.is_some()]
        .iter()
        .filter(|&&b| b)
        .count();
    if sources != 1 {
        return write_json_error(
            stream,
            400,
            "Provide a 24-word (or 12-word) recovery phrase, a mscseed1... recovery code, or an encrypted .mcw backup file.",
        );
    }
    // Validate BIP-39 phrase checksum upfront before touching disk or spawning a child.
    let phrase_seed_hex = if let Some(phrase) = rec_phrase {
        let res = mastercoin_wire::bip39::mnemonic_to_seed32(&phrase);
        drop(phrase);
        match res {
            Ok(mut seed) => {
                let encoded = ZeroizingString::new(hex::encode(&seed));
                for b in seed.iter_mut() {
                    unsafe { std::ptr::write_volatile(b, 0) };
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                Some(encoded)
            }
            Err(e) => return write_json_error(stream, 400, &e),
        }
    } else {
        None
    };

    let wallet_path = match resolve_desktop_wallet_path(cfg) {
        Ok(p) => p,
        Err(e) => return write_json_error(stream, 500, &e),
    };
    let existed_before = wallet_path.is_file();
    if existed_before && !confirm_overwrite {
        return write_json_error(
            stream,
            409,
            "A saved wallet already exists for this network. Check confirm overwrite to replace it.",
        );
    }

    let mut rt = wallet_rt
        .lock()
        .map_err(|_| "wallet runtime lock poisoned".to_string())?;
    let ui_alive = rt.is_child_alive();
    if probe_tcp(cfg.shielded_addr) && !ui_alive {
        return write_json_error(
            stream,
            409,
            "Another shielded wallet daemon is already listening on this port.",
        );
    }

    // MSC-MED-08: generate the per-daemon Bearer token BEFORE stopping the active
    // wallet or moving the existing wallet file aside, so an RNG failure leaves
    // both the running wallet and on-disk wallet untouched (and all ZeroizingString
    // secrets are scrubbed automatically on drop).
    let effective_socks = rt.socks5_override.or(cfg.socks5_proxy);
    let token_hex = match crate::supervisor::generate_random_hex_32() {
        Ok(tok) => ZeroizingString::new(tok),
        Err(e) => return write_json_error(stream, 500, &e),
    };

    rt.stop_wallet();

    // MSC-MED-08: move the existing wallet aside to a 0600 sibling `.bak`
    // via an atomic rename instead of deleting it up front; WalletBackupGuard
    // restores it by atomic rename on any failure or panic unwind and only
    // deletes `.bak` once `commit()` is called after the new wallet is ready.
    let mut backup_guard = match WalletBackupGuard::stage(&wallet_path) {
        Ok(g) => g,
        Err(e) => return write_json_error(stream, 500, &e),
    };

    let mut child = match crate::supervisor::spawn_shielded_wallet_child(
        cfg.shielded_addr,
        &cfg.pool_addr,
        &token_hex,
        &cfg.network,
        &wallet_path,
        &local_pass,
        effective_socks,
    ) {
        Ok(c) => c,
        Err(e) => return write_json_error(stream, 500, &e),
    };
    if let Err(e) = wait_for_shielded_child(&mut child, cfg.shielded_addr, Duration::from_secs(10))
    {
        let _ = child.kill();
        let _ = child.wait();
        return write_json_error(stream, 500, &e);
    }

    let restore_body = if let Some(sh) = phrase_seed_hex {
        let body = ZeroizingString::new(format!(
            "{{\"confirm_overwrite\":true,\"seed_hex\":\"{}\",\"save_passphrase\":\"{}\"}}",
            crate::ux::escape_json(&sh),
            crate::ux::escape_json(&local_pass),
        ));
        drop(sh);
        body
    } else if let Some(rc) = rec_code {
        let body = ZeroizingString::new(format!(
            "{{\"confirm_overwrite\":true,\"recovery_code\":\"{}\",\"save_passphrase\":\"{}\"}}",
            crate::ux::escape_json(&rc),
            crate::ux::escape_json(&local_pass),
        ));
        drop(rc);
        body
    } else {
        let b64 = mcw_b64.unwrap();
        ZeroizingString::new(format!(
            "{{\"confirm_overwrite\":true,\"mcw_base64\":\"{}\",\"passphrase\":\"{}\",\"save_passphrase\":\"{}\"}}",
            crate::ux::escape_json(&b64),
            crate::ux::escape_json(&mcw_pass),
            crate::ux::escape_json(&local_pass),
        ))
    };
    drop(local_pass);
    drop(mcw_pass);
    let auth_val = ZeroizingString::new(format!("Bearer {}", token_hex.as_str()));
    let headers = [("Authorization", auth_val.as_str())];
    let forward_res = http_forward(
        cfg.shielded_addr,
        "POST",
        "/wallet/restore",
        &headers,
        Some(&restore_body),
    );
    drop(restore_body);
    drop(auth_val);
    match forward_res {
        Ok((200, _resp)) => {
            backup_guard.commit();
            rt.child = Some(child);
            rt.child_using_tor = effective_socks.is_some();
            rt.token_hex = Some(token_hex.into_inner_unchecked());
            rt.wallet_file = Some(wallet_path.clone());
            drop(rt);
            let json = format!(
                "{{\"ok\":true,\"state\":\"ready\",\"wallet_file\":\"{}\"}}",
                crate::ux::escape_json(&wallet_path.to_string_lossy())
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Ok((st, resp)) => {
            let _ = child.kill();
            let _ = child.wait();
            let err_msg = extract_json_str(&resp, "error").unwrap_or_else(|| {
                "Import failed — check your recovery code or backup password.".to_string()
            });
            write_json_error(stream, if st >= 400 { st } else { 400 }, &err_msg)
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            write_json_error(stream, 502, &format!("wallet import failed: {}", e))
        }
    }
}

fn handle_wallet_lock(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wallet_rt: &Mutex<WalletRuntime>,
) -> Result<(), String> {
    let mut rt = wallet_rt
        .lock()
        .map_err(|_| "wallet runtime lock poisoned".to_string())?;
    if !rt.is_child_alive() {
        if probe_tcp(cfg.shielded_addr) {
            return write_json_error(
                stream,
                409,
                "This wallet was started outside the desktop UI and cannot be locked from here.",
            );
        }
        return write_http(
            stream,
            200,
            "application/json",
            br#"{"ok":true,"state":"locked"}"#,
        );
    }
    rt.stop_wallet();
    write_http(
        stream,
        200,
        "application/json",
        br#"{"ok":true,"state":"locked"}"#,
    )
}

fn handle_tor_enable(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wallet_rt: &Mutex<WalletRuntime>,
) -> Result<(), String> {
    if let Some(existing) = cfg.socks5_proxy {
        if probe_tcp(existing) {
            let mut wallet_locked_for_tor = false;
            let mut restart_required = false;
            if let Ok(mut rt) = wallet_rt.lock() {
                if rt.is_child_alive() && !rt.child_using_tor {
                    rt.stop_wallet();
                    wallet_locked_for_tor = true;
                } else if !rt.is_child_alive() && probe_tcp(cfg.shielded_addr) {
                    restart_required = true;
                }
            }
            let json = format!(
                "{{\"ok\":true,\"socks5_addr\":\"{}\",\"source\":\"Active\",\"wallet_locked_for_tor\":{},\"restart_required\":{}}}",
                existing, wallet_locked_for_tor, restart_required
            );
            return write_http(stream, 200, "application/json", json.as_bytes());
        }
    }
    let mut tmp_cfg = cfg.clone();
    tmp_cfg.socks5_proxy = None;
    match crate::supervisor::ManagedTor::start_or_detect(&mut tmp_cfg) {
        Ok(Some(managed)) => {
            let addr = managed.socks_addr;
            let source = managed.source_label.clone();
            let mut wallet_locked_for_tor = false;
            let mut restart_required = false;
            if let Ok(mut rt) = wallet_rt.lock() {
                rt.socks5_override = Some(addr);
                rt.managed_tor = Some(managed);
                // Privacy invariant: never leave an already-unlocked wallet child on clearnet
                // while reporting Tor active — stop/lock it so the next unlock routes via --socks5.
                if rt.is_child_alive() && !rt.child_using_tor {
                    rt.stop_wallet();
                    wallet_locked_for_tor = true;
                } else if !rt.is_child_alive() && probe_tcp(cfg.shielded_addr) {
                    restart_required = true;
                }
            }
            let json = format!(
                "{{\"ok\":true,\"socks5_addr\":\"{}\",\"source\":\"{}\",\"wallet_locked_for_tor\":{},\"restart_required\":{}}}",
                addr,
                crate::ux::escape_json(&source),
                wallet_locked_for_tor,
                restart_required,
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Ok(None) => write_json_error(
            stream,
            404,
            "No local Tor installation found — open Tor Browser or install Tor (brew install tor).",
        ),
        Err(e) => write_json_error(stream, 500, &e),
    }
}

fn handle_hw_devices(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    match enumerate_hwi_devices(&cfg.network) {
        Ok((hwi_available, devices_json)) => {
            let json = format!(
                "{{\"ok\":true,\"network\":\"{}\",\"hwi_available\":{},\"devices\":{},\"supported_usb\":[\"trezor\",\"ledger\",\"coldcard\",\"bitbox02\",\"jade\",\"keepkey\"],\"supported_airgapped\":[\"coldcard\",\"seedsigner\",\"keystone\",\"passport\",\"sparrow\"]}}",
                crate::ux::escape_json(&cfg.network),
                hwi_available,
                devices_json,
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 500, &e),
    }
}

fn handle_hw_descriptors(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let dev_type = match take_unique_str(&fields, "device_type") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing device_type"),
    };
    let fp = match take_unique_str(&fields, "fingerprint") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing fingerprint"),
    };
    match hwi_get_descriptors(&cfg.network, dev_type, fp) {
        Ok(raw_json) => {
            let json = format!("{{\"ok\":true,\"descriptors\":{}}}", raw_json);
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_hw_sign_psbt(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let dev_type = match take_unique_str(&fields, "device_type") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing device_type"),
    };
    let fp = match take_unique_str(&fields, "fingerprint") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing fingerprint"),
    };
    let psbt = match take_unique_str(&fields, "psbt") {
        Ok(Some(v)) if !v.trim().is_empty() => v,
        _ => return write_json_error(stream, 400, "missing psbt"),
    };
    match hwi_sign_psbt(&cfg.network, dev_type, fp, psbt) {
        Ok(raw_json) => {
            let json = format!("{{\"ok\":true,\"result\":{}}}", raw_json);
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_hw_psbt_build(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let input_txid = match take_unique_str(&fields, "input_txid") {
        Ok(Some(v)) => v.to_string(),
        _ => return write_json_error(stream, 400, "missing input_txid"),
    };
    let input_vout = match take_unique_u64(&fields, "input_vout") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v as u32,
        Ok(None) => 0,
        _ => return write_json_error(stream, 400, "invalid input_vout"),
    };
    let input_value_sats = match take_unique_u64(&fields, "input_value_sats") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing input_value_sats"),
    };
    let input_address = match take_unique_str(&fields, "input_address") {
        Ok(Some(v)) => v.to_string(),
        _ => return write_json_error(stream, 400, "missing input_address"),
    };
    let recipient_address = match take_unique_str(&fields, "recipient_address") {
        Ok(Some(v)) => v.to_string(),
        _ => return write_json_error(stream, 400, "missing recipient_address"),
    };
    let change_address = match take_unique_str(&fields, "change_address") {
        Ok(Some(v)) if !v.trim().is_empty() => v.to_string(),
        _ => input_address.clone(),
    };
    let property_id = match take_unique_u64(&fields, "property_id") {
        Ok(Some(v)) if v >= 1 && v <= u32::MAX as u64 => v as u32,
        Ok(None) => 1,
        _ => return write_json_error(stream, 400, "invalid property_id"),
    };
    let amount_atomic = match take_unique_u64(&fields, "amount_atomic") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing amount_atomic"),
    };
    let fee_sats = match take_unique_u64(&fields, "fee_sats") {
        Ok(Some(v)) => v,
        Ok(None) => 1_000,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let req = ClassCPsbtBuildRequest {
        network: cfg.network.clone(),
        input_txid,
        input_vout,
        input_value_sats,
        input_address,
        recipient_address,
        change_address,
        property_id,
        amount_atomic,
        fee_sats,
    };
    match build_class_c_simple_send_psbt(&req) {
        Ok(built) => {
            let json = format!(
                "{{\"ok\":true,\"psbt_base64\":\"{}\",\"unsigned_tx_hex\":\"{}\",\"recipient_vout\":{},\"recipient_dust_sats\":{},\"change_sats\":{},\"fee_sats\":{},\"op_return_hex\":\"{}\"}}",
                crate::ux::escape_json(&built.psbt_base64),
                crate::ux::escape_json(&built.unsigned_tx_hex),
                built.recipient_vout,
                built.recipient_dust_sats,
                built.change_sats,
                built.fee_sats,
                crate::ux::escape_json(&built.op_return_hex),
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_hw_psbt_inspect(stream: &mut TcpStream, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let psbt = match take_unique_str(&fields, "psbt") {
        Ok(Some(v)) if !v.trim().is_empty() => v,
        _ => return write_json_error(stream, 400, "missing psbt"),
    };
    match inspect_psbt_base64(psbt) {
        Ok(info) => {
            let warns: Vec<String> = info
                .warnings
                .iter()
                .map(|w| format!("\"{}\"", crate::ux::escape_json(w)))
                .collect();
            let prop_json = info
                .omni_property_id
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            let amt_json = info
                .omni_amount_atomic
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            let vout_json = info
                .recipient_vout
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            let json = format!(
                "{{\"ok\":true,\"txid\":\"{}\",\"total_inputs\":{},\"signed_inputs\":{},\"finalized_inputs\":{},\"is_fully_signed\":{},\"output_count\":{},\"total_output_sats\":{},\"omni_summary\":\"{}\",\"omni_property_id\":{},\"omni_amount_atomic\":{},\"recipient_vout\":{},\"warnings\":[{}]}}",
                crate::ux::escape_json(&info.txid),
                info.total_inputs,
                info.signed_inputs,
                info.finalized_inputs,
                info.is_fully_signed,
                info.output_count,
                info.total_output_sats,
                crate::ux::escape_json(&info.omni_summary),
                prop_json,
                amt_json,
                vout_json,
                warns.join(","),
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_hw_watch_only_upsert(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    store: &WatchOnlyStore,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let entry = WatchOnlyWallet {
        id: take_unique_str(&fields, "id")
            .ok()
            .flatten()
            .unwrap_or("")
            .to_string(),
        label: take_unique_str(&fields, "label")
            .ok()
            .flatten()
            .unwrap_or("")
            .to_string(),
        signer_kind: take_unique_str(&fields, "signer_kind")
            .ok()
            .flatten()
            .unwrap_or("watch_only")
            .to_string(),
        fingerprint: take_unique_str(&fields, "fingerprint")
            .ok()
            .flatten()
            .unwrap_or("")
            .to_string(),
        descriptor: take_unique_str(&fields, "descriptor")
            .ok()
            .flatten()
            .unwrap_or("")
            .to_string(),
        network: take_unique_str(&fields, "network")
            .ok()
            .flatten()
            .unwrap_or(&cfg.network)
            .to_string(),
    };
    match store.upsert(entry) {
        Ok(_) => {
            let j = store.to_json();
            write_http(stream, 200, "application/json", j.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn desktop_uri_network(net: &str) -> Result<mastercoin_wire::UriNetwork, String> {
    match net.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(mastercoin_wire::UriNetwork::Mainnet),
        "testnet" | "test" => Ok(mastercoin_wire::UriNetwork::Testnet),
        "signet" => Ok(mastercoin_wire::UriNetwork::Signet),
        "regtest" => Ok(mastercoin_wire::UriNetwork::Regtest),
        other => Err(format!("unsupported network '{other}'")),
    }
}

fn uri_network_str(net: mastercoin_wire::UriNetwork) -> &'static str {
    match net {
        mastercoin_wire::UriNetwork::Mainnet => "mainnet",
        mastercoin_wire::UriNetwork::Testnet => "testnet",
        mastercoin_wire::UriNetwork::Signet => "signet",
        mastercoin_wire::UriNetwork::Regtest => "regtest",
    }
}

fn uri_recipient_kind_str(kind: mastercoin_wire::RecipientKind) -> &'static str {
    match kind {
        mastercoin_wire::RecipientKind::StarkPrivate => "stark_private",
        mastercoin_wire::RecipientKind::ShieldedHybridPq => "shielded_hybrid_pq",
        mastercoin_wire::RecipientKind::QsbL1 => "qsb_l1",
        mastercoin_wire::RecipientKind::BitcoinL1 => "bitcoin_l1",
    }
}

fn handle_uri_parse(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let raw = match take_unique_str(&fields, "uri") {
        Ok(Some(v)) if !v.trim().is_empty() => v,
        _ => return write_json_error(stream, 400, "missing uri"),
    };
    let allow_any_net = fields
        .iter()
        .find(|f| f.key == "allow_any_network")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    let require_tor = fields
        .iter()
        .find(|f| f.key == "require_tor_clearing")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);

    let parsed = match mastercoin_wire::MastercoinPaymentUri::parse(raw) {
        Ok(u) => u,
        Err(e) => return write_json_error(stream, 400, &e.to_string()),
    };
    if !allow_any_net {
        let expected = match desktop_uri_network(&cfg.network) {
            Ok(n) => n,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        let compatible = parsed.network == expected
            || (expected == mastercoin_wire::UriNetwork::Signet
                && parsed.network == mastercoin_wire::UriNetwork::Testnet
                && matches!(
                    parsed.recipient_kind,
                    mastercoin_wire::RecipientKind::BitcoinL1
                        | mastercoin_wire::RecipientKind::ShieldedHybridPq
                        | mastercoin_wire::RecipientKind::QsbL1
                ));
        if !compatible {
            return write_json_error(
                stream,
                400,
                &format!(
                    "URI network mismatch: desktop is '{}' but URI recipient is '{}'",
                    cfg.network,
                    uri_network_str(parsed.network)
                ),
            );
        }
    }
    if require_tor {
        if let Err(e) = parsed.require_tor_clearing() {
            return write_json_error(stream, 400, &e.to_string());
        }
    }

    let rails_json: Vec<String> = parsed
        .rails
        .iter()
        .map(|r| format!("\"{}\"", r.as_str()))
        .collect();
    let asset_json = parsed
        .asset_id
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let amt_json = parsed
        .amount_atomic
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let exp_json = parsed
        .expires_at_unix
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let clearing_json = parsed
        .clearinghouse
        .as_deref()
        .map(|c| format!("\"{}\"", crate::ux::escape_json(c)))
        .unwrap_or_else(|| "null".to_string());
    let label_json = parsed
        .label
        .as_deref()
        .map(|l| format!("\"{}\"", crate::ux::escape_json(l)))
        .unwrap_or_else(|| "null".to_string());
    let memo_json = parsed
        .memo
        .as_deref()
        .map(|m| format!("\"{}\"", crate::ux::escape_json(m)))
        .unwrap_or_else(|| "null".to_string());
    let json = format!(
        "{{\"ok\":true,\"recipient\":\"{}\",\"recipient_kind\":\"{}\",\"network\":\"{}\",\"asset_id\":{},\"amount_atomic\":{},\"rails\":[{}],\"clearinghouse\":{},\"clearing_is_onion\":{},\"expires_at_unix\":{},\"label\":{},\"memo\":{}}}",
        crate::ux::escape_json(&parsed.recipient),
        uri_recipient_kind_str(parsed.recipient_kind),
        uri_network_str(parsed.network),
        asset_json,
        amt_json,
        rails_json.join(","),
        clearing_json,
        parsed.clearing_is_onion(),
        exp_json,
        label_json,
        memo_json,
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_uri_build(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let recipient = match take_unique_str(&fields, "recipient") {
        Ok(Some(v)) if !v.trim().is_empty() => v,
        _ => return write_json_error(stream, 400, "missing recipient"),
    };
    let base = match mastercoin_wire::MastercoinPaymentUri::parse(&format!("mastercoin:{recipient}"))
    {
        Ok(u) => u,
        Err(e) => return write_json_error(stream, 400, &e.to_string()),
    };
    let expected = match desktop_uri_network(&cfg.network) {
        Ok(n) => n,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let compatible = base.network == expected
        || (expected == mastercoin_wire::UriNetwork::Signet
            && base.network == mastercoin_wire::UriNetwork::Testnet
            && matches!(
                base.recipient_kind,
                mastercoin_wire::RecipientKind::BitcoinL1
                    | mastercoin_wire::RecipientKind::ShieldedHybridPq
                    | mastercoin_wire::RecipientKind::QsbL1
            ));
    if !compatible {
        return write_json_error(
            stream,
            400,
            &format!(
                "recipient network '{}' does not match desktop network '{}'",
                uri_network_str(base.network),
                cfg.network
            ),
        );
    }
    let asset_id = match take_unique_u64(&fields, "asset_id") {
        Ok(Some(v)) => match u32::try_from(v) {
            Ok(id) => Some(id),
            Err(_) => return write_json_error(stream, 400, "asset_id exceeds u32"),
        },
        Ok(None) => None,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let amount_atomic = match take_unique_u64(&fields, "amount_atomic") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let expires_at_unix = match take_unique_u64(&fields, "expires_at_unix") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let clearinghouse = take_unique_str(&fields, "clearinghouse")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let label = take_unique_str(&fields, "label")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let memo = take_unique_str(&fields, "memo")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let mut rails = Vec::new();
    if let Ok(Some(csv)) = take_unique_str(&fields, "rails") {
        for tok in csv.split(',').filter(|s| !s.trim().is_empty()) {
            match mastercoin_wire::PaymentRail::from_str_strict(tok.trim()) {
                Some(r) => {
                    if !rails.contains(&r) {
                        rails.push(r);
                    }
                }
                None => {
                    return write_json_error(
                        stream,
                        400,
                        &format!("unsupported rail '{}'", tok.trim()),
                    );
                }
            }
        }
    }
    let uri = mastercoin_wire::MastercoinPaymentUri {
        recipient: base.recipient,
        recipient_kind: base.recipient_kind,
        network: base.network,
        asset_id,
        amount_atomic,
        rails,
        clearinghouse,
        expires_at_unix,
        label,
        memo,
    };
    match uri.to_uri_string() {
        Ok(encoded) => {
            let json = format!(
                "{{\"ok\":true,\"uri\":\"{}\",\"recipient_kind\":\"{}\",\"network\":\"{}\"}}",
                crate::ux::escape_json(&encoded),
                uri_recipient_kind_str(uri.recipient_kind),
                uri_network_str(uri.network),
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e.to_string()),
    }
}

fn parse_pubkey_hex(hex_str: &str, label: &str) -> Result<[u8; 33], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 66 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{} must be a 33-byte compressed secp256k1 pubkey (66 hex chars)",
            label
        ));
    }
    let raw = hex::decode(trimmed).map_err(|_| format!("invalid hex for {}", label))?;
    raw.try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

fn handle_private_escrow(stream: &mut TcpStream, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let buyer_hex = match take_unique_str(&fields, "buyer_pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing buyer_pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let seller_hex = match take_unique_str(&fields, "seller_pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing seller_pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let agent_hex = match take_unique_str(&fields, "agent_pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing agent_pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let buyer_pk = match parse_pubkey_hex(buyer_hex, "buyer_pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let seller_pk = match parse_pubkey_hex(seller_hex, "seller_pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let agent_pk = match parse_pubkey_hex(agent_hex, "agent_pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let trade_nonce = match take_unique_str(&fields, "trade_nonce") {
        Ok(Some(s)) if !s.trim().is_empty() => match parse_hex_32(s, "trade_nonce") {
            Ok(n) => n,
            Err(e) => return write_json_error(stream, 400, &e),
        },
        Ok(_) => match random_trade_nonce() {
            Ok(n) => n,
            Err(e) => return write_json_error(stream, 500, &e),
        },
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let network_str = match take_unique_str(&fields, "network") {
        Ok(Some(v)) => v,
        Ok(None) => "regtest",
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let network = match network_str.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Network::Mainnet,
        "testnet" | "test" | "signet" => Network::Testnet,
        "regtest" => Network::Regtest,
        other => {
            return write_json_error(
                stream,
                400,
                &format!(
                    "unsupported network '{}' (use mainnet, testnet, or regtest)",
                    other
                ),
            );
        }
    };

    let property_id_u64 = match take_unique_u64(&fields, "property_id") {
        Ok(Some(v)) => v,
        Ok(None) => 1,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    if property_id_u64 == 0 || property_id_u64 > u32::MAX as u64 {
        return write_json_error(stream, 400, "property_id must be in 1..=u32::MAX");
    }
    let property_id = property_id_u64 as u32;

    let amount = match take_unique_u64(&fields, "amount") {
        Ok(Some(v)) => v,
        Ok(None) => 100_000_000,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    if amount == 0 || amount > i64::MAX as u64 {
        return write_json_error(stream, 400, "amount must be in 1..=i64::MAX");
    }

    let session = match PrivateEscrowSession::derive_2of3(
        buyer_pk,
        seller_pk,
        agent_pk,
        trade_nonce,
        network,
    ) {
        Ok(s) => s,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let receipt_salt = match random_trade_nonce() {
        Ok(s) => s,
        Err(e) => return write_json_error(stream, 500, &e),
    };
    let receipt_commitment = match session.blinded_receipt_commitment(
        property_id,
        amount,
        ReceiptOutcome::HappyPath,
        &receipt_salt,
    ) {
        Ok(c) => c,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let resp = format!(
        concat!(
            "{{\"ok\":true,",
            "\"privacy_mode\":\"ephemeral_2of3_zero_key_reuse\",",
            "\"trade_id\":\"{}\",",
            "\"trade_nonce\":\"{}\",",
            "\"p2sh_address\":\"{}\",",
            "\"script_hash\":\"{}\",",
            "\"redeem_script_hex\":\"{}\",",
            "\"buyer_ephemeral_pubkey\":\"{}\",",
            "\"seller_ephemeral_pubkey\":\"{}\",",
            "\"agent_ephemeral_pubkey\":\"{}\",",
            "\"property_id\":{},",
            "\"amount\":{},",
            "\"blinded_receipt_commitment\":\"{}\",",
            "\"receipt_salt\":\"{}\",",
            "\"static_keys_exposed_on_l1\":false,",
            "\"happy_path_agent_visible\":false}}"
        ),
        hex::encode(&session.trade_id),
        hex::encode(&session.trade_nonce),
        session.escrow_script.address.encode(),
        hex::encode(&session.escrow_script.script_hash),
        hex::encode(&session.escrow_script.redeem_script),
        hex::encode(&session.buyer_ephemeral_pubkey),
        hex::encode(&session.seller_ephemeral_pubkey),
        hex::encode(&session.agent_ephemeral_pubkey),
        property_id,
        amount,
        hex::encode(&receipt_commitment),
        hex::encode(&receipt_salt),
    );
    write_http(stream, 200, "application/json", resp.as_bytes())
}

/// Ensures `POST /api/v1/shielded/send` defaults to Shuffled Epoch Batching (`"batched":true`)
/// unless the caller explicitly provides a valid unique top-level boolean `"batched"` field.
///
/// Always places `"batched":<bool>` first in the JSON object so downstream flat parsers
/// (`mastercoin-shielded-wallet`) cannot be shadowed by nested `"batched"` keys or memos.
pub fn ensure_batched_default(body: &str) -> Result<String, String> {
    let fields = parse_top_level_json_object(body)?;
    let mut batched_val: Option<bool> = None;
    let mut other_entries: Vec<&str> = Vec::with_capacity(fields.len());

    for entry in &fields {
        if entry.key == "batched" {
            if batched_val.is_some() {
                return Err("duplicate 'batched' key in shielded send body".to_string());
            }
            match entry.value {
                JsonValue::Bool(b) => batched_val = Some(b),
                _ => return Err("'batched' must be a JSON boolean (true or false)".to_string()),
            }
        } else {
            other_entries.push(entry.raw_entry);
        }
    }

    let batched_bool = batched_val.unwrap_or(true);
    let mut out = String::with_capacity(body.len() + 18);
    out.push_str(if batched_bool {
        "{\"batched\":true"
    } else {
        "{\"batched\":false"
    });
    for raw in other_entries {
        out.push(',');
        out.push_str(raw);
    }
    out.push('}');
    Ok(out)
}

/// Validates `POST /api/v1/shielded/cover` and normalizes it to `{"asset_id":<u32>}`
/// (defaulting empty or omitted `asset_id` to `1` as required by `mastercoin-shielded-wallet`).
pub fn validate_cover_body(body: &str) -> Result<String, String> {
    if body.trim().is_empty() {
        return Ok("{\"asset_id\":1}".to_string());
    }
    let fields = parse_top_level_json_object(body)?;
    let asset_id = take_unique_u64(&fields, "asset_id")?.unwrap_or(1);
    if asset_id > u32::MAX as u64 {
        return Err("asset_id must be in 0..=u32::MAX".to_string());
    }
    Ok(format!("{{\"asset_id\":{}}}", asset_id))
}

/// Validates `POST /api/v1/shielded/subaddress` and normalizes optional `account` and `index`
/// (`u32`) fields, rejecting unknown keys, duplicate keys, wrong types, and out-of-range values.
pub fn validate_subaddress_body(body: &str) -> Result<String, String> {
    if body.trim().is_empty() {
        return Ok("{\"account\":0}".to_string());
    }
    let fields = parse_top_level_json_object(body)?;
    for entry in &fields {
        if entry.key != "account" && entry.key != "index" {
            return Err(format!(
                "unknown field '{}' in shielded subaddress request",
                truncate_err_token(&entry.key)
            ));
        }
    }
    let account = take_unique_u64(&fields, "account")?.unwrap_or(0);
    if account > u32::MAX as u64 {
        return Err("account must be in 0..=u32::MAX".to_string());
    }
    if let Some(index) = take_unique_u64(&fields, "index")? {
        if index > u32::MAX as u64 {
            return Err("index must be in 0..=u32::MAX".to_string());
        }
        Ok(format!("{{\"account\":{},\"index\":{}}}", account, index))
    } else {
        Ok(format!("{{\"account\":{}}}", account))
    }
}

fn lock_wot<'a>(wot: &'a Mutex<WotGraph>) -> Result<std::sync::MutexGuard<'a, WotGraph>, String> {
    wot.lock()
        .map_err(|_| "internal WOT store lock poisoned".to_string())
}

fn lock_cursors<'a>(
    cursors: &'a Mutex<MirrorCursorBook>,
) -> Result<std::sync::MutexGuard<'a, MirrorCursorBook>, String> {
    cursors
        .lock()
        .map_err(|_| "internal WOT cursor lock poisoned".to_string())
}

fn truncate_err_token(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars().take(48) {
        out.push(ch);
    }
    if s.chars().count() > 48 {
        out.push_str("...");
    }
    out
}

fn parse_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 32 bytes (64 hex chars)", label));
    }
    let raw = hex::decode(trimmed).map_err(|_| format!("invalid hex for {}", label))?;
    raw.try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

fn parse_der_sig_hex(hex_str: &str, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex_str.trim();
    if trimmed.len() < 16
        || trimmed.len() > 144
        || trimmed.len() % 2 != 0
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "{} must be a BIP-66 DER signature (16..=144 hex chars)",
            label
        ));
    }
    hex::decode(trimmed).map_err(|_| format!("invalid hex for {}", label))
}

fn parse_receipt_outcome(s: &str) -> Result<ReceiptOutcome, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "happy_path" | "happy" => Ok(ReceiptOutcome::HappyPath),
        "dispute_buyer" => Ok(ReceiptOutcome::DisputeBuyer),
        "dispute_seller" => Ok(ReceiptOutcome::DisputeSeller),
        "dispute_split" => Ok(ReceiptOutcome::DisputeSplit),
        "timeout_refund" => Ok(ReceiptOutcome::TimeoutRefund),
        other => Err(format!("unsupported outcome '{}'", truncate_err_token(other))),
    }
}

fn persist_wot_if_configured(cfg: &DesktopConfig, graph: &WotGraph) -> Result<(), String> {
    if let Some(ref path) = cfg.wot_store_path {
        save_wot_graph(path, graph)?;
    }
    Ok(())
}

fn handle_wot_seed(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_hex = match take_unique_str(&fields, "pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pubkey = match parse_pubkey_hex(pk_hex, "pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let remove = match take_unique_bool(&fields, "remove") {
        Ok(Some(b)) => b,
        Ok(None) => false,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let weight_opt = if remove {
        None
    } else {
        let w = match take_unique_u64(&fields, "weight") {
            Ok(Some(w)) => w,
            Ok(None) => 100,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        if w == 0 || w > 100 {
            return write_json_error(stream, 400, "weight must be in 1..=100");
        }
        Some(w as u8)
    };

    let result: Result<String, (u16, String)> = {
        let mut guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        let mut_res = if remove {
            guard.remove_trusted_seed(&pubkey);
            Ok(())
        } else {
            guard.add_trusted_seed(pubkey, weight_opt.unwrap_or(100))
        };
        match mut_res {
            Ok(()) => match persist_wot_if_configured(cfg, &guard) {
                Ok(()) => Ok(guard.counts_json()),
                Err(e) => Err((500, format!("failed to persist WOT store: {}", e))),
            },
            Err(e) => Err((400, e)),
        }
    };
    match result {
        Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
        Err((code, e)) => write_json_error(stream, code, &e),
    }
}

fn handle_wot_evaluate(
    stream: &mut TcpStream,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_hex = match take_unique_str(&fields, "pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pubkey = match parse_pubkey_hex(pk_hex, "pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role_str = match take_unique_str(&fields, "role") {
        Ok(Some(r)) => r,
        Ok(None) => "seller",
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role = match WotRole::parse(role_str) {
        Ok(r) => r,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let eval_res = {
        let guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        guard.evaluate(pubkey, role).map(|ev| ev.to_json())
    };
    match eval_res {
        Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_wot_export_passport(
    stream: &mut TcpStream,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_hex = match take_unique_str(&fields, "pubkey") {
        Ok(Some(v)) => v,
        Ok(None) => return write_json_error(stream, 400, "missing pubkey"),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pubkey = match parse_pubkey_hex(pk_hex, "pubkey") {
        Ok(k) => k,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role_str = match take_unique_str(&fields, "role") {
        Ok(Some(r)) => r,
        Ok(None) => "seller",
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let role = match WotRole::parse(role_str) {
        Ok(r) => r,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let bundle_json = {
        let guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        export_passport_bundle_json(&guard, &pubkey, role)
    };
    write_http(stream, 200, "application/json", bundle_json.as_bytes())
}

enum VerifiedWotArtifact {
    Card(IdentityCard),
    Attestation(WotAttestation),
    BlindedTrade(BlindedTradeProof),
    AnonymousReview(AnonymousReview),
}

fn handle_wot_ingest(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot: &Mutex<WotGraph>,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    // Support portable Passport Bundles (`schema: "mastercoin-wot-bundle-v1"`) directly.
    if let Ok(Some("mastercoin-wot-bundle-v1")) = take_unique_str(&fields, "schema") {
        let bundle_res: Result<String, (u16, String)> = {
            let mut guard = match lock_wot(wot) {
                Ok(g) => g,
                Err(e) => return write_json_error(stream, 500, &e),
            };
            match ingest_bundle_or_artifact_json(&mut guard, body) {
                Ok(report) => {
                    if report.accepted > 0 {
                        if let Err(e) = persist_wot_if_configured(cfg, &guard) {
                            return write_json_error(
                                stream,
                                500,
                                &format!("failed to persist WOT store: {}", e),
                            );
                        }
                    }
                    Ok(report.to_json())
                }
                Err(e) => Err((400, e)),
            }
        };
        return match bundle_res {
            Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
            Err((code, e)) => write_json_error(stream, code, &e),
        };
    }
    let kind = match take_unique_str(&fields, "kind") {
        Ok(Some(k)) => k,
        Ok(None) => {
            return write_json_error(
                stream,
                400,
                "missing kind (card, attestation, blinded_trade, anonymous_review) or schema mastercoin-wot-bundle-v1",
            )
        }
        Err(e) => return write_json_error(stream, 400, &e),
    };

    // Parse and verify all cryptographic signatures BEFORE acquiring the global WOT Mutex.
    let parsed: Result<VerifiedWotArtifact, String> = match kind {
        "card" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported IdentityCard version {}", version));
            }
            let pk = parse_pubkey_hex(
                take_unique_str(&fields, "identity_pubkey")?.ok_or("missing identity_pubkey")?,
                "identity_pubkey",
            )?;
            let role = WotRole::parse(take_unique_str(&fields, "role")?.ok_or("missing role")?)?;
            let display_name = take_unique_str(&fields, "display_name")?
                .ok_or("missing display_name")?
                .to_string();
            let onion_endpoint = take_unique_nullable_str(&fields, "onion_endpoint")?
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let shielded_address_hash =
                match take_unique_nullable_str(&fields, "shielded_address_hash")? {
                    Some(h) if !h.trim().is_empty() => {
                        Some(parse_hex_32(h, "shielded_address_hash")?)
                    }
                    _ => None,
                };
            let fee_bps_u64 = take_unique_u64(&fields, "fee_bps")?.unwrap_or(0);
            if fee_bps_u64 > 10_000 {
                return Err("fee_bps exceeds 10000".to_string());
            }
            let bond_address = take_unique_nullable_str(&fields, "bond_address")?
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let created_at =
                take_unique_u64(&fields, "created_at")?.ok_or("missing created_at")?;
            let signature = parse_der_sig_hex(
                take_unique_str(&fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            let card = IdentityCard {
                version: 1,
                identity_pubkey: pk,
                role,
                display_name,
                onion_endpoint,
                shielded_address_hash,
                fee_bps: fee_bps_u64 as u16,
                bond_address,
                created_at,
                signature,
            };
            if !card.verify()? {
                return Err("IdentityCard signature verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::Card(card))
        })(),
        "attestation" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported WotAttestation version {}", version));
            }
            let issuer = parse_pubkey_hex(
                take_unique_str(&fields, "issuer_pubkey")?.ok_or("missing issuer_pubkey")?,
                "issuer_pubkey",
            )?;
            let subject = parse_pubkey_hex(
                take_unique_str(&fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let role = WotRole::parse(take_unique_str(&fields, "role")?.ok_or("missing role")?)?;
            let action =
                take_unique_str(&fields, "action")?.ok_or("missing action (vouch or revoke)")?;
            let att_kind = match action.trim().to_ascii_lowercase().as_str() {
                "vouch" => {
                    let w =
                        take_unique_u64(&fields, "weight")?.ok_or("missing weight for vouch")?;
                    if w == 0 || w > 100 {
                        return Err("vouch weight must be in 1..=100".to_string());
                    }
                    AttestationKind::Vouch { weight: w as u8 }
                }
                "revoke" => {
                    let rh = match take_unique_nullable_str(&fields, "reason_hash")? {
                        Some(s) if !s.trim().is_empty() => parse_hex_32(s, "reason_hash")?,
                        _ => [0u8; 32],
                    };
                    AttestationKind::Revoke { reason_hash: rh }
                }
                other => {
                    return Err(format!(
                        "unsupported attestation action '{}'",
                        truncate_err_token(other)
                    ))
                }
            };
            let issued_at = take_unique_u64(&fields, "issued_at")?.ok_or("missing issued_at")?;
            let note_hash = match take_unique_nullable_str(&fields, "note_hash")? {
                Some(s) if !s.trim().is_empty() => parse_hex_32(s, "note_hash")?,
                _ => [0u8; 32],
            };
            let signature = parse_der_sig_hex(
                take_unique_str(&fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            let att = WotAttestation {
                version: 1,
                issuer_pubkey: issuer,
                subject_pubkey: subject,
                role,
                kind: att_kind,
                issued_at,
                note_hash,
                signature,
            };
            if !att.verify()? {
                return Err("WotAttestation signature verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::Attestation(att))
        })(),
        "blinded_trade" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported BlindedTradeProof version {}", version));
            }
            let subject = parse_pubkey_hex(
                take_unique_str(&fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let subject_role = WotRole::parse(
                take_unique_str(&fields, "subject_role")?.ok_or("missing subject_role")?,
            )?;
            let counterparty = parse_pubkey_hex(
                take_unique_str(&fields, "counterparty_pubkey")?
                    .ok_or("missing counterparty_pubkey")?,
                "counterparty_pubkey",
            )?;
            let receipt_commitment = parse_hex_32(
                take_unique_str(&fields, "receipt_commitment")?
                    .ok_or("missing receipt_commitment")?,
                "receipt_commitment",
            )?;
            let amount_tier_u64 = take_unique_u64(&fields, "amount_tier")?.unwrap_or(0);
            if amount_tier_u64 > 4 {
                return Err("amount_tier must be in 0..=4".to_string());
            }
            let outcome = parse_receipt_outcome(
                take_unique_str(&fields, "outcome")?.unwrap_or("happy_path"),
            )?;
            let issued_at = take_unique_u64(&fields, "issued_at")?.ok_or("missing issued_at")?;
            let signature = parse_der_sig_hex(
                take_unique_str(&fields, "signature")?.ok_or("missing signature")?,
                "signature",
            )?;
            let proof = BlindedTradeProof {
                version: 1,
                subject_pubkey: subject,
                subject_role,
                counterparty_pubkey: counterparty,
                receipt_commitment,
                amount_tier: amount_tier_u64 as u8,
                outcome,
                issued_at,
                signature,
            };
            if !proof.verify()? {
                return Err("BlindedTradeProof signature verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::BlindedTrade(proof))
        })(),
        "anonymous_review" => (|| {
            let version = take_unique_u64(&fields, "version")?.unwrap_or(1);
            if version != 1 {
                return Err(format!("unsupported AnonymousReview version {}", version));
            }
            let issuer = parse_pubkey_hex(
                take_unique_str(&fields, "issuer_pubkey")?.ok_or("missing issuer_pubkey")?,
                "issuer_pubkey",
            )?;
            let subject = parse_pubkey_hex(
                take_unique_str(&fields, "subject_pubkey")?.ok_or("missing subject_pubkey")?,
                "subject_pubkey",
            )?;
            let subject_role = WotRole::parse(
                take_unique_str(&fields, "subject_role")?.ok_or("missing subject_role")?,
            )?;
            let token_id = parse_hex_32(
                take_unique_str(&fields, "token_id")?.ok_or("missing token_id")?,
                "token_id",
            )?;
            let reviewer_eph = parse_pubkey_hex(
                take_unique_str(&fields, "reviewer_ephemeral_pubkey")?
                    .ok_or("missing reviewer_ephemeral_pubkey")?,
                "reviewer_ephemeral_pubkey",
            )?;
            let blind_r = parse_pubkey_hex(
                take_unique_str(&fields, "blind_r")?.ok_or("missing blind_r")?,
                "blind_r",
            )?;
            let blind_s = parse_hex_32(
                take_unique_str(&fields, "blind_s")?.ok_or("missing blind_s")?,
                "blind_s",
            )?;
            let rating_u64 = take_unique_u64(&fields, "rating")?.ok_or("missing rating")?;
            if rating_u64 < 1 || rating_u64 > 5 {
                return Err("rating must be in 1..=5".to_string());
            }
            let comment_hash = match take_unique_nullable_str(&fields, "comment_hash")? {
                Some(s) if !s.trim().is_empty() => parse_hex_32(s, "comment_hash")?,
                _ => [0u8; 32],
            };
            let issued_at = take_unique_u64(&fields, "issued_at")?.ok_or("missing issued_at")?;
            let review_signature = parse_der_sig_hex(
                take_unique_str(&fields, "review_signature")?.ok_or("missing review_signature")?,
                "review_signature",
            )?;
            let rev = AnonymousReview {
                version: 1,
                token: BlindReviewToken {
                    issuer_pubkey: issuer,
                    subject_pubkey: subject,
                    subject_role,
                    token_id,
                    reviewer_ephemeral_pubkey: reviewer_eph,
                    blind_r,
                    blind_s,
                },
                rating: rating_u64 as u8,
                comment_hash,
                issued_at,
                review_signature,
            };
            if !rev.verify()? {
                return Err("AnonymousReview verification failed".to_string());
            }
            Ok(VerifiedWotArtifact::AnonymousReview(rev))
        })(),
        other => Err(format!(
            "unsupported WOT artifact kind '{}' (use card, attestation, blinded_trade, or anonymous_review)",
            truncate_err_token(other)
        )),
    };

    let artifact = match parsed {
        Ok(a) => a,
        Err(e) => return write_json_error(stream, 400, &e),
    };

    let insert_res: Result<String, (u16, String)> = {
        let mut guard = match lock_wot(wot) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        let r = match artifact {
            VerifiedWotArtifact::Card(c) => guard.insert_verified_card(c),
            VerifiedWotArtifact::Attestation(a) => guard.insert_verified_attestation(a),
            VerifiedWotArtifact::BlindedTrade(p) => guard.insert_verified_blinded_trade(p),
            VerifiedWotArtifact::AnonymousReview(r) => guard.insert_verified_anonymous_review(r),
        };
        match r {
            Ok(()) => match persist_wot_if_configured(cfg, &guard) {
                Ok(()) => Ok(guard.counts_json()),
                Err(e) => Err((500, format!("failed to persist WOT store: {}", e))),
            },
            Err(e) => Err((400, e)),
        }
    };
    match insert_res {
        Ok(j) => write_http(stream, 200, "application/json", j.as_bytes()),
        Err((code, e)) => write_json_error(stream, code, &e),
    }
}

fn handle_wot_mirrors(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot_state: &WotSharedState,
) -> Result<(), String> {
    let mirrors = canonical_configured_mirrors(cfg);
    let items: Vec<String> = {
        let guard = match lock_cursors(&wot_state.cursors) {
            Ok(g) => g,
            Err(e) => return write_json_error(stream, 500, &e),
        };
        mirrors
            .iter()
            .map(|m| {
                format!(
                    "{{\"mirror\":\"{}\",\"since\":{}}}",
                    crate::ux::escape_json(m),
                    guard.get(m)
                )
            })
            .collect()
    };
    let json = format!(
        "{{\"ok\":true,\"socks5_configured\":{},\"store_persisted\":{},\"cursors_persisted\":{},\"mirrors_count\":{},\"mirrors\":[{}]}}",
        cfg.socks5_proxy.is_some(),
        cfg.wot_store_path.is_some(),
        cfg.wot_cursors_path.is_some(),
        mirrors.len(),
        items.join(",")
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn merge_verified_graph_delta(dst: &mut WotGraph, t0: &WotGraph, staged: &WotGraph) {
    let seed_keys: std::collections::BTreeSet<[u8; 33]> = dst
        .trusted_seeds()
        .into_iter()
        .map(|(pk, _)| pk)
        .collect();
    let t0_atts = t0.attestations();
    let t0_cards = t0.cards();
    let t0_receipts = t0.receipts();
    let t0_reviews = t0.reviews();

    for att in staged.attestations() {
        if !t0_atts.contains(&att) && seed_keys.contains(&att.issuer_pubkey) {
            let _ = dst.insert_verified_attestation(att);
        }
    }
    for att in staged.attestations() {
        if !t0_atts.contains(&att) && !seed_keys.contains(&att.issuer_pubkey) {
            let _ = dst.insert_verified_attestation(att);
        }
    }
    for card in staged.cards() {
        if !t0_cards.contains(&card) {
            let _ = dst.insert_verified_card(card);
        }
    }
    for proof in staged.receipts() {
        if !t0_receipts.contains(&proof) {
            let _ = dst.insert_verified_blinded_trade(proof);
        }
    }
    for rev in staged.reviews() {
        if !t0_reviews.contains(&rev) {
            let _ = dst.insert_verified_anonymous_review(rev);
        }
    }
}

fn handle_wot_mirror_sync(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    wot_state: &WotSharedState,
    body: &str,
) -> Result<(), String> {
    let unique_mirrors = canonical_configured_mirrors(cfg);
    if unique_mirrors.is_empty() {
        return write_json_error(
            stream,
            400,
            "no WOT mirrors configured; start mastercoin-desktop with --wot-mirrors <host:port,...> (and --socks5 for .onion)",
        );
    }

    let min_mirrors: usize = if body.trim().is_empty() {
        1
    } else {
        let fields = match parse_top_level_json_object(body) {
            Ok(f) => f,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        for f in &fields {
            if f.key != "min_mirrors" {
                return write_json_error(
                    stream,
                    400,
                    &format!(
                        "unsupported field '{}' (mirrors are operator-configured via --wot-mirrors)",
                        truncate_err_token(&f.key)
                    ),
                );
            }
        }
        match take_unique_u64(&fields, "min_mirrors") {
            Ok(None) => 1,
            Ok(Some(v)) if v >= 1 && v <= (unique_mirrors.len() as u64) => v as usize,
            Ok(Some(_)) => {
                return write_json_error(
                    stream,
                    400,
                    &format!("min_mirrors must be in 1..={}", unique_mirrors.len()),
                );
            }
            Err(e) => return write_json_error(stream, 400, &e),
        }
    };

    // Single-flight mirror sync; never holds graph/cursor locks across Tor/network I/O or socket writes.
    let sync_result: Result<String, (u16, String)> = (|| {
        let _sync_guard = wot_state
            .sync_lock
            .lock()
            .map_err(|_| (500u16, "internal WOT sync lock poisoned".to_string()))?;

        let (t0_graph, mut staged_cursors) = {
            let wg = lock_wot(&wot_state.graph).map_err(|e| (500u16, e))?;
            let cg = lock_cursors(&wot_state.cursors).map_err(|e| (500u16, e))?;
            (wg.clone(), cg.clone())
        };
        let mut staged_graph = t0_graph.clone();

        let report = sync_mirrors_into_graph(
            &cfg.wot_mirrors,
            cfg.socks5_proxy,
            &mut staged_graph,
            &mut staged_cursors,
            min_mirrors,
        )
        .map_err(|e| (502u16, format!("WOT mirror sync failed: {}", e)))?;

        // Commit only newly synced delta artifacts and changed cursors under locks.
        {
            let mut wg = lock_wot(&wot_state.graph).map_err(|e| (500u16, e))?;
            let mut cg = lock_cursors(&wot_state.cursors).map_err(|e| (500u16, e))?;
            if report.total_accepted > 0 {
                let mut candidate_graph = wg.clone();
                merge_verified_graph_delta(&mut candidate_graph, &t0_graph, &staged_graph);
                persist_wot_if_configured(cfg, &candidate_graph)
                    .map_err(|e| (500u16, format!("failed to persist WOT store after mirror sync: {}", e)))?;
                *wg = candidate_graph;
            }
            if *cg != staged_cursors {
                if let Some(ref cpath) = cfg.wot_cursors_path {
                    save_mirror_cursors(cpath, &staged_cursors)
                        .map_err(|e| (500u16, format!("failed to persist WOT mirror cursors: {}", e)))?;
                }
                *cg = staged_cursors;
            }
        }

        Ok(report.to_json())
    })();

    match sync_result {
        Ok(json) => write_http(stream, 200, "application/json", json.as_bytes()),
        Err((code, msg)) => write_json_error(stream, code, &msg),
    }
}

fn handle_l1_rpc(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    // Allowlist read-only Omni/Bitcoin info methods from the desktop shell.
    const ALLOWED: &[&str] = &[
        "omni_getinfo",
        "omni_getproperty",
        "omni_listproperties",
        "omni_getbalance",
        "omni_getallbalancesforaddress",
        "omni_gettransaction",
        "omni_getnonfungibletokens",
        "omni_getnonfungibletokendata",
        "omni_getpegstatus",
        "getblockchaininfo",
    ];
    let Some(method) = extract_top_level_json_string(body, "method") else {
        return write_json_error(stream, 400, "missing or invalid JSON-RPC method field");
    };
    if !ALLOWED.contains(&method.as_str()) {
        return write_json_error(
            stream,
            403,
            "method not in desktop shell read-only L1 allowlist",
        );
    }

    let mut extra_headers = Vec::new();
    if let Some(ref key) = cfg.proxy_api_key {
        extra_headers.push(("X-API-Key", key.as_str()));
    }
    match http_forward(cfg.proxy_addr, "POST", "/", &extra_headers, Some(body)) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("L1 proxy unavailable: {}", e)),
    }
}

fn raw_field_value<'a>(fields: &'a [JsonField<'a>], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|f| f.key == key)
        .and_then(|f| f.raw_entry.split_once(':').map(|(_, v)| v.trim()))
}

pub fn normalize_desktop_network(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok("mainnet"),
        "signet" => Ok("signet"),
        "testnet" | "test" | "testnet3" => Ok("testnet"),
        "regtest" => Ok("regtest"),
        other => Err(format!(
            "invalid --network '{}' (expected mainnet, signet, testnet, or regtest)",
            other
        )),
    }
}

fn expected_shielded_prefix_for_network(network: &str) -> &'static str {
    match network.trim().to_ascii_lowercase().as_str() {
        "signet" | "testnet" | "test" | "testnet3" => "tmsc1",
        "regtest" => "rmsc1",
        _ => "msc1",
    }
}

fn split_shielded_prefix(lower: &str) -> Option<(&'static str, &str)> {
    if let Some(rest) = lower.strip_prefix("msc1") {
        Some(("msc1", rest))
    } else if let Some(rest) = lower.strip_prefix("smsc1") {
        Some(("smsc1", rest))
    } else if let Some(rest) = lower.strip_prefix("tmsc1") {
        Some(("tmsc1", rest))
    } else if let Some(rest) = lower.strip_prefix("rmsc1") {
        Some(("rmsc1", rest))
    } else {
        None
    }
}

fn is_canonical_stark_private_addr(raw: &str) -> bool {
    mastercoin_wire::decode_unified_address(raw.trim()).is_ok()
}

fn is_shielded_unified_addr(raw: &str) -> bool {
    let s = raw.trim();
    if s.starts_with("msc1:") || s.starts_with("MSC1:") {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    split_shielded_prefix(&lower).is_some()
}

fn validate_msc1_syntax(raw: &str) -> Result<&'static str, String> {
    let s = raw.trim();
    if s.starts_with("msc1:") || s.starts_with("MSC1:") {
        return Err(
            "legacy desktop 'msc1:' format is no longer supported; use the universal checksummed 'msc1...'/'tmsc1...'/'rmsc1...' unified address"
                .to_string(),
        );
    }
    if s.starts_with("mscs1") || s.starts_with("MSCS1") {
        return Err(
            "legacy 'mscs1...' prefix is deprecated; use the universal checksummed 'msc1...'/'tmsc1...'/'rmsc1...' unified address"
                .to_string(),
        );
    }
    if s.len() <= 5 || s.len() > 2200 {
        return Err("shielded address has invalid length".to_string());
    }
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("shielded address must not mix uppercase and lowercase".to_string());
    }
    let lower = s.to_ascii_lowercase();
    let Some((prefix, data)) = split_shielded_prefix(&lower) else {
        return Err(
            "shielded unified address must start with 'msc1' (mainnet), 'smsc1' (signet), 'tmsc1' (testnet), or 'rmsc1' (regtest)"
                .to_string(),
        );
    };
    if data.is_empty() {
        return Err("shielded address has empty payload".to_string());
    }
    const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if !data.bytes().all(|b| BECH32_CHARS.contains(&b)) {
        return Err("shielded address contains invalid Bech32 characters".to_string());
    }
    Ok(prefix)
}

fn handle_shielded_address(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    let Some(ref tok) = cfg.shielded_token_hex else {
        return write_json_error(
            stream,
            503,
            "shielded wallet token not configured (start with --shielded-token <64hex>)",
        );
    };
    let auth_val = format!("Bearer {}", tok);
    let headers = [("Authorization", auth_val.as_str())];
    match http_forward(cfg.shielded_addr, "GET", "/wallet/address", &headers, None) {
        Ok((status, resp_body)) => {
            if status == 200 {
                let existing_msc1 = extract_json_str(&resp_body, "address")
                    .filter(|a| is_shielded_unified_addr(a));
                if let (Some(addr), Some(prefix)) = (
                    existing_msc1.as_deref(),
                    resp_body.trim_end().strip_suffix('}'),
                ) {
                    let enriched = format!(
                        "{},\"unified_address\":\"{}\"}}",
                        prefix,
                        crate::ux::escape_json(addr)
                    );
                    return write_http(stream, status, "application/json", enriched.as_bytes());
                }
            }
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("shielded wallet unavailable: {}", e)),
    }
}

/// Normalizes `POST /api/v1/shielded/send`: accepts the universal checksummed single-string
/// `"address":"msc1..."` (or `"recipient":"msc1..."`) OR direct `{spend_pk, x25519_pk, mlkem768_ek}`
/// fields, and preserves shuffled epoch batching (`batched: true`).
pub fn normalize_shielded_send_body(body: &str) -> Result<String, String> {
    normalize_shielded_send_body_for_network(body, "mainnet")
}

/// Network-scoped variant of [`normalize_shielded_send_body`] that rejects cross-network
/// recipient addresses (e.g. `msc1...` on Signet or `tmsc1...` on mainnet).
pub fn normalize_shielded_send_body_for_network(
    body: &str,
    network: &str,
) -> Result<String, String> {
    let fields = parse_top_level_json_object(body)?;
    let single_addr = take_unique_str(&fields, "address")?
        .or(take_unique_str(&fields, "recipient")?);
    if let Some(recip_raw) = single_addr {
        let trimmed = recip_raw.trim();
        let asset_id = take_unique_u64(&fields, "asset_id")?.unwrap_or(1);
        let amount = take_unique_u64(&fields, "amount")?
            .ok_or_else(|| "missing required 'amount'".to_string())?;
        if amount == 0 {
            return Err("amount must be > 0".to_string());
        }
        let memo = take_unique_str(&fields, "memo")?.unwrap_or("");
        let batched = match fields.iter().find(|f| f.key == "batched") {
            Some(f) => match f.value {
                JsonValue::Bool(b) => b,
                _ => return Err("batched must be a boolean".to_string()),
            },
            None => true,
        };
        let got_prefix = validate_msc1_syntax(trimmed)?;
        if is_canonical_stark_private_addr(trimmed) {
            return Err(
                "canonical unified StarkPrivate recipients are not Hybrid-PQ shielded pool addresses"
                    .to_string(),
            );
        }
        let expected_prefix = expected_shielded_prefix_for_network(network);
        if got_prefix != expected_prefix {
            return Err(format!(
                "shielded address network mismatch: active network '{}' expects '{}...' but got '{}...'",
                network, expected_prefix, got_prefix
            ));
        }
        return Ok(format!(
            "{{\"address\":\"{}\",\"asset_id\":{},\"amount\":{},\"memo\":\"{}\",\"batched\":{}}}",
            crate::ux::escape_json(trimmed),
            asset_id,
            amount,
            crate::ux::escape_json(memo),
            batched
        ));
    }
    ensure_batched_default(body)
}

fn qsb_rpc_call(
    cfg: &DesktopConfig,
    method: &str,
    params_json: &str,
) -> Result<(u16, String), String> {
    let Some(addr) = cfg.qsb_rpc_addr else {
        return Err(
            "QSB wallet RPC not configured (restart mastercoin-desktop with --qsb-rpc-addr 127.0.0.1:38332 --qsb-rpc-wallet qsb_signet)"
                .to_string(),
        );
    };
    let path = match cfg.qsb_rpc_wallet {
        Some(ref w) if !w.trim().is_empty() => format!("/wallet/{}", w.trim()),
        _ => "/".to_string(),
    };
    let rpc_body = format!(
        "{{\"jsonrpc\":\"1.0\",\"id\":\"desktop-qsb\",\"method\":\"{}\",\"params\":{}}}",
        crate::ux::escape_json(method),
        params_json
    );
    let auth_header = match (&cfg.qsb_rpc_user, &cfg.qsb_rpc_pass) {
        (Some(u), Some(p)) => Some(format!(
            "Basic {}",
            encode_b64_standard(format!("{}:{}", u, p).as_bytes())
        )),
        _ => None,
    };
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(ref ah) = auth_header {
        headers.push(("Authorization", ah.as_str()));
    }
    http_forward(addr, "POST", &path, &headers, Some(&rpc_body))
}

fn handle_qsb_status(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    match qsb_rpc_call(cfg, "qsbpoolstatus", "[]") {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_qsb_create(stream: &mut TcpStream, cfg: &DesktopConfig) -> Result<(), String> {
    match qsb_rpc_call(cfg, "createqsbaddress", "[]") {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_qsb_fund(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let qsb_id = match take_unique_str(&fields, "qsb_id") {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim(),
        _ => return write_json_error(stream, 400, "missing required 'qsb_id'"),
    };
    let confirm = fields
        .iter()
        .find(|f| f.key == "confirm")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirm {
        return write_json_error(
            stream,
            400,
            "funding requires explicit confirm=true after reviewing amount and destination",
        );
    }
    let amount_f64: f64 = match fields.iter().find(|f| f.key == "amount_btc") {
        Some(f) => match &f.value {
            JsonValue::Num(s) | JsonValue::Str(s) => match s.trim().parse::<f64>() {
                Ok(v) if v.is_finite() && v >= 0.0003 => v,
                _ => {
                    return write_json_error(
                        stream,
                        400,
                        "amount_btc must be >= 0.0003 BTC (safely above ~29,826 sat QSB dust threshold)",
                    );
                }
            },
            _ => return write_json_error(stream, 400, "amount_btc must be a number"),
        },
        None => return write_json_error(stream, 400, "missing required 'amount_btc'"),
    };
    let params = format!("[\"{}\",{:.8}]", crate::ux::escape_json(qsb_id), amount_f64);
    match qsb_rpc_call(cfg, "fundqsbaddress", &params) {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_qsb_export_grind(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let txid = match take_unique_str(&fields, "txid") {
        Ok(Some(v)) if v.trim().len() == 64 && v.trim().bytes().all(|b| b.is_ascii_hexdigit()) => {
            v.trim()
        }
        _ => return write_json_error(stream, 400, "txid must be a 64-character hex string"),
    };
    let vout = match take_unique_u64(&fields, "vout") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v,
        _ => return write_json_error(stream, 400, "vout must be a u32 integer"),
    };
    let dest = match take_unique_str(&fields, "destination") {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim(),
        _ => return write_json_error(stream, 400, "missing required 'destination'"),
    };
    if is_shielded_unified_addr(dest) {
        let body = format!(
            "{{\"ok\":false,\"requires_shielded_bridge\":true,\"shielded_recipient\":\"{}\",\"error\":\"Bitcoin L1 QSB cannot pay a shielded msc1... address directly. Route Hop 1 to your Signet Shielded Bridge deposit address (tb1q.../qsbt1...), then execute Hop 2 (Shielded PQ send) to this msc1... recipient.\"}}",
            crate::ux::escape_json(dest)
        );
        return write_http(stream, 400, "application/json", body.as_bytes());
    }
    let fee_sat = take_unique_u64(&fields, "fee_sat")
        .ok()
        .flatten()
        .unwrap_or(31_000)
        .clamp(1_000, 10_000_000);
    let provider = take_unique_str(&fields, "provider")
        .ok()
        .flatten()
        .unwrap_or("colab");

    let params = format!(
        "[\"{}\",{},\"{}\",\"\",null,null,{}]",
        crate::ux::escape_json(txid),
        vout,
        crate::ux::escape_json(dest),
        fee_sat
    );
    let (st, resp) = match qsb_rpc_call(cfg, "exportqsbgrind", &params) {
        Ok(r) => r,
        Err(e) => return write_json_error(stream, 503, &e),
    };
    if st >= 400 {
        return write_http(stream, st, "application/json", resp.as_bytes());
    }
    let rpc_fields = match parse_top_level_json_object(&resp) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 502, &format!("invalid RPC JSON: {}", e)),
    };
    let bundle_raw = match raw_field_value(&rpc_fields, "result") {
        Some(v) if v.starts_with('{') => v,
        _ => return write_http(stream, st, "application/json", resp.as_bytes()),
    };
    let audit_json = match audit_qsb_wizard_bundle(bundle_raw, provider) {
        Ok(j) => j,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let out = format!(
        "{{\"ok\":true,\"safe_public_only\":true,\"bundle\":{},\"audit\":{}}}",
        bundle_raw, audit_json
    );
    write_http(stream, 200, "application/json", out.as_bytes())
}

fn handle_qsb_spend(stream: &mut TcpStream, cfg: &DesktopConfig, body: &str) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let txid = match take_unique_str(&fields, "txid") {
        Ok(Some(v)) if v.trim().len() == 64 && v.trim().bytes().all(|b| b.is_ascii_hexdigit()) => {
            v.trim()
        }
        _ => return write_json_error(stream, 400, "txid must be a 64-character hex string"),
    };
    let vout = match take_unique_u64(&fields, "vout") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v,
        _ => return write_json_error(stream, 400, "vout must be a u32 integer"),
    };
    let dest = match take_unique_str(&fields, "destination") {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim(),
        _ => return write_json_error(stream, 400, "missing required 'destination'"),
    };
    if is_shielded_unified_addr(dest) {
        let body = format!(
            "{{\"ok\":false,\"requires_shielded_bridge\":true,\"shielded_recipient\":\"{}\",\"error\":\"Bitcoin L1 QSB cannot pay a shielded msc1... address directly. Route Hop 1 to your Signet Shielded Bridge deposit address (tb1q.../qsbt1...), then execute Hop 2 (Shielded PQ send) to this msc1... recipient.\"}}",
            crate::ux::escape_json(dest)
        );
        return write_http(stream, 400, "application/json", body.as_bytes());
    }
    let locktime = match take_unique_u64(&fields, "locktime") {
        Ok(Some(v)) if v <= u32::MAX as u64 => v,
        _ => return write_json_error(stream, 400, "locktime must be a u32 integer"),
    };
    let r1_raw = match fields.iter().find(|f| f.key == "round1_indices") {
        Some(f) => match &f.value {
            JsonValue::Str(s) => s.as_str(),
            JsonValue::Compound => raw_field_value(&fields, "round1_indices").unwrap_or(""),
            _ => "",
        },
        None => "",
    };
    let r2_raw = match fields.iter().find(|f| f.key == "round2_indices") {
        Some(f) => match &f.value {
            JsonValue::Str(s) => s.as_str(),
            JsonValue::Compound => raw_field_value(&fields, "round2_indices").unwrap_or(""),
            _ => "",
        },
        None => "",
    };
    let r1 = match parse_and_validate_hors_indices(r1_raw, "round1_indices") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let r2 = match parse_and_validate_hors_indices(r2_raw, "round2_indices") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let fmt_arr = |v: &[u32]| -> String {
        let s: Vec<String> = v.iter().map(|x| x.to_string()).collect();
        format!("[{}]", s.join(","))
    };
    let params = format!(
        "[\"{}\",{},\"{}\",{},{},{}]",
        crate::ux::escape_json(txid),
        vout,
        crate::ux::escape_json(dest),
        locktime,
        fmt_arr(&r1),
        fmt_arr(&r2)
    );
    match qsb_rpc_call(cfg, "createqsbspend", &params) {
        Ok((st, resp)) => write_http(stream, st, "application/json", resp.as_bytes()),
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn validate_backup_dest_path(dest: &str) -> Result<&str, String> {
    let trimmed = dest.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("destination path must be 1..=512 characters".to_string());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("destination path contains invalid control characters".to_string());
    }
    let path = std::path::Path::new(trimmed);
    if !path.is_absolute() {
        return Err("destination path must be an absolute file path".to_string());
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("destination path must not contain '..' traversal segments".to_string());
        }
    }
    Ok(trimmed)
}

fn handle_qsb_backup(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(stream, 400, "wallet backup requires explicit confirm=true");
    }
    let dest_raw = match take_unique_str(&fields, "destination") {
        Ok(Some(v)) => v,
        _ => return write_json_error(stream, 400, "missing required 'destination' path"),
    };
    let dest = match validate_backup_dest_path(dest_raw) {
        Ok(d) => d,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let params = format!("[\"{}\"]", crate::ux::escape_json(dest));
    match qsb_rpc_call(cfg, "backupwallet", &params) {
        Ok((st, resp)) => {
            if st == 200 && resp.contains("\"error\":null") {
                let out = format!(
                    "{{\"ok\":true,\"destination\":\"{}\",\"rpc\":{}}}",
                    crate::ux::escape_json(dest),
                    resp
                );
                write_http(stream, 200, "application/json", out.as_bytes())
            } else {
                write_http(stream, st, "application/json", resp.as_bytes())
            }
        }
        Err(e) => write_json_error(stream, 503, &e),
    }
}

fn handle_shielded_backup(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(stream, 400, "shielded backup requires explicit confirm=true");
    }
    let pass = match take_unique_str(&fields, "passphrase") {
        Ok(Some(p)) if p.len() >= 8 && p.len() <= 512 => p,
        Ok(Some(_)) => {
            return write_json_error(stream, 400, "passphrase must be 8..=512 characters");
        }
        _ => return write_json_error(stream, 400, "missing required 'passphrase'"),
    };
    let norm = format!(
        "{{\"passphrase\":\"{}\",\"confirm\":true}}",
        crate::ux::escape_json(pass)
    );
    proxy_shielded(stream, cfg, "POST", "/wallet/backup", Some(&norm))
}

fn handle_shielded_export_seed(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm_reveal_secret")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(
            stream,
            400,
            "export-seed requires explicit confirm_reveal_secret=true",
        );
    }
    proxy_shielded(
        stream,
        cfg,
        "POST",
        "/wallet/export-seed",
        Some(r#"{"confirm_reveal_secret":true}"#),
    )
}

fn handle_shielded_restore(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let fields = match parse_top_level_json_object(body) {
        Ok(f) => f,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let confirmed = fields
        .iter()
        .find(|f| f.key == "confirm_overwrite")
        .map(|f| matches!(f.value, JsonValue::Bool(true)))
        .unwrap_or(false);
    if !confirmed {
        return write_json_error(
            stream,
            400,
            "restore requires explicit confirm_overwrite=true",
        );
    }
    let mcw_b64 = match take_unique_str(&fields, "mcw_base64") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let rec_phrase = match take_unique_str(&fields, "recovery_phrase") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let rec_code = match take_unique_str(&fields, "recovery_code") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let seed_hex = match take_unique_str(&fields, "seed_hex") {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let supplied = [
        mcw_b64.is_some(),
        rec_phrase.is_some(),
        rec_code.is_some(),
        seed_hex.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    if supplied != 1 {
        return write_json_error(
            stream,
            400,
            "provide exactly one of 'mcw_base64', 'recovery_phrase', 'recovery_code', or 'seed_hex'",
        );
    }
    let mut parts = vec!["\"confirm_overwrite\":true".to_string()];
    if let Some(b64) = mcw_b64 {
        let pass = match take_unique_str(&fields, "passphrase") {
            Ok(Some(p)) if !p.is_empty() && p.len() <= 512 => p,
            _ => {
                return write_json_error(
                    stream,
                    400,
                    "restoring from mcw_base64 requires 'passphrase'",
                );
            }
        };
        parts.push(format!("\"mcw_base64\":\"{}\"", crate::ux::escape_json(b64)));
        parts.push(format!("\"passphrase\":\"{}\"", crate::ux::escape_json(pass)));
    } else if let Some(phrase) = rec_phrase {
        let seed = match mastercoin_wire::bip39::mnemonic_to_seed32(phrase) {
            Ok(s) => s,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        parts.push(format!("\"seed_hex\":\"{}\"", hex::encode(&seed)));
    } else if let Some(rc) = rec_code {
        parts.push(format!(
            "\"recovery_code\":\"{}\"",
            crate::ux::escape_json(rc.trim())
        ));
    } else if let Some(sh) = seed_hex {
        parts.push(format!(
            "\"seed_hex\":\"{}\"",
            crate::ux::escape_json(sh.trim())
        ));
    }
    if let Ok(Some(sp)) = take_unique_str(&fields, "save_passphrase") {
        if !sp.is_empty() && sp.len() <= 512 {
            parts.push(format!(
                "\"save_passphrase\":\"{}\"",
                crate::ux::escape_json(sp)
            ));
        }
    }
    let norm = format!("{{{}}}", parts.join(","));
    proxy_shielded(stream, cfg, "POST", "/wallet/restore", Some(&norm))
}

fn proxy_shielded(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(), String> {
    let Some(ref tok) = cfg.shielded_token_hex else {
        return write_json_error(
            stream,
            503,
            "shielded wallet token not configured (start with --shielded-token <64hex>)",
        );
    };
    let auth_val = format!("Bearer {}", tok);
    let headers = [("Authorization", auth_val.as_str())];
    match http_forward(cfg.shielded_addr, method, path, &headers, body) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("shielded wallet unavailable: {}", e)),
    }
}

fn proxy_sponsor(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(), String> {
    match http_forward(cfg.sponsor_addr, method, path, &[], body) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("sponsor relay unavailable: {}", e)),
    }
}

fn probe_tcp(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn http_forward(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect {}: {}", addr, e))?;
    let timeout = Duration::from_secs(BACKEND_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {}", e))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {}", e))?;
    let resp_str = String::from_utf8(resp).map_err(|e| format!("utf8: {}", e))?;
    let (headers, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(502);
    Ok((status, resp_body.to_string()))
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), String> {
    write_http_with_headers(stream, status, content_type, body, &[])
}

fn write_http_with_headers(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        header.push_str(&format!("{}: {}\r\n", k, v));
    }
    header.push_str("\r\n");
    stream
        .write_all(header.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())
}

fn write_json_error(stream: &mut TcpStream, status: u16, msg: &str) -> Result<(), String> {
    let escaped = crate::ux::escape_json(msg);
    let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", escaped);
    write_http(stream, status, "application/json", body.as_bytes())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Constant-time string equality for session-token comparison.
fn session_token_eq(candidate: &str, expected: &str) -> bool {
    let a = candidate.trim().as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Extracts a single `bootstrap=<token>` query parameter, rejecting duplicates.
fn extract_bootstrap_param(query: &str) -> Result<Option<&str>, &'static str> {
    let mut found: Option<&str> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == "bootstrap" {
            if found.is_some() {
                return Err("duplicate bootstrap parameter");
            }
            found = Some(v);
        }
    }
    Ok(found)
}

/// MSC-HIGH-06: atomically validates and invalidates the single-use bootstrap token.
/// Wrong guesses do not consume a still-active token; valid redemption consumes and
/// zeroizes it immediately so replays fail closed.
fn consume_bootstrap_token(
    state: &Mutex<Option<String>>,
    candidate: &str,
) -> Result<bool, &'static str> {
    if candidate.is_empty() {
        return Ok(false);
    }
    let mut guard = state.lock().map_err(|_| "bootstrap lock poisoned")?;
    let matches = match guard.as_deref() {
        Some(expected) => session_token_eq(candidate, expected),
        None => false,
    };
    if matches {
        if let Some(mut tok) = guard.take() {
            zeroize_string(&mut tok);
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

/// MSC-HIGH-06: true iff the request carries the per-launch session token via
/// the `mastercoin_session` cookie, `X-Mastercoin-Session`, or Bearer auth.
fn request_has_valid_session(
    cookie_hdr: Option<&str>,
    authorization_hdr: Option<&str>,
    session_hdr: Option<&str>,
    session_token: &str,
) -> bool {
    if let Some(h) = session_hdr {
        if session_token_eq(h, session_token) {
            return true;
        }
    }
    if let Some(h) = authorization_hdr {
        if let Some(tok) = h.trim().strip_prefix("Bearer ") {
            if session_token_eq(tok, session_token) {
                return true;
            }
        }
    }
    if let Some(h) = cookie_hdr {
        for pair in h.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k.trim() == "mastercoin_session" && session_token_eq(v, session_token) {
                    return true;
                }
            }
        }
    }
    false
}

/// Splits a Host/authority value into (host, port); port must be explicit.
fn split_host_port(authority: &str) -> Option<(&str, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b == b'/' || b == b'@') {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        let port: u16 = after.strip_prefix(':')?.parse().ok()?;
        Some((v6, port))
    } else {
        let (h, p) = trimmed.rsplit_once(':')?;
        Some((h, p.parse().ok()?))
    }
}

fn host_part_is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

/// MSC-HIGH-06: Host must be a loopback name/IP on the exact bound port.
fn host_header_matches_listen(host: &str, listen: &SocketAddr) -> bool {
    match split_host_port(host) {
        Some((h, port)) => port == listen.port() && host_part_is_loopback(h),
        None => false,
    }
}

/// MSC-HIGH-06: Origin must be http://<loopback>:<exact bound port>.
fn origin_matches_listen(origin: &str, listen: &SocketAddr) -> bool {
    let trimmed = origin.trim();
    let rest = match trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    {
        Some(r) => r,
        None => return false,
    };
    host_header_matches_listen(rest, listen)
}

const MAX_JSON_NESTING_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Str(String),
    Bool(bool),
    Num(String),
    Null,
    Compound,
}

#[derive(Debug, Clone)]
struct JsonField<'a> {
    key: String,
    value: JsonValue,
    raw_entry: &'a str,
}

struct StrictJsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape in JSON string".to_string());
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("non-hex digit in \\uXXXX escape".to_string());
        }
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| "invalid \\uXXXX escape".to_string())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return String::from_utf8(out)
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string());
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape in JSON string".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in JSON string".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low surrogate in JSON string".to_string());
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        };
                        let mut utf8_buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
                    }
                    _ => return Err("invalid escape sequence in JSON string".to_string()),
                }
            } else {
                out.push(b);
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated JSON number".to_string());
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("trailing decimal point in JSON number".to_string());
            }
        }
        if self.pos < self.bytes.len()
            && (self.bytes[self.pos] == b'e' || self.bytes[self.pos] == b'E')
        {
            self.pos += 1;
            if self.pos < self.bytes.len()
                && (self.bytes[self.pos] == b'+' || self.bytes[self.pos] == b'-')
            {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("missing exponent digits in JSON number".to_string());
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON value".to_string());
        }
        match self.bytes[self.pos] {
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b'{' => {
                self.skip_object(depth + 1)?;
                Ok(JsonValue::Compound)
            }
            b'[' => {
                self.skip_array(depth + 1)?;
                Ok(JsonValue::Compound)
            }
            b't' => {
                if self.src[self.pos..].starts_with("true") {
                    self.pos += 4;
                    Ok(JsonValue::Bool(true))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with("false") {
                    self.pos += 5;
                    Ok(JsonValue::Bool(false))
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with("null") {
                    self.pos += 4;
                    Ok(JsonValue::Null)
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            b'-' | b'0'..=b'9' => Ok(JsonValue::Num(self.parse_number()?)),
            _ => Err("unexpected token in JSON value".to_string()),
        }
    }

    fn skip_object(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            let _ = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("expected ':' in nested JSON object".to_string());
            }
            self.pos += 1;
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated nested JSON object".to_string());
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("expected ',' or '}' in nested JSON object".to_string()),
            }
        }
    }

    fn skip_array(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON array".to_string());
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }
}

/// Strictly parses a top-level RFC 8259 JSON object, rejecting trailing commas,
/// mismatched brackets, invalid escapes, garbage primitives, and trailing characters.
fn parse_top_level_json_object(json: &str) -> Result<Vec<JsonField<'_>>, String> {
    let mut cur = StrictJsonCursor::new(json);
    cur.skip_ws();
    if cur.pos >= cur.bytes.len() || cur.bytes[cur.pos] != b'{' {
        return Err("expected JSON object".to_string());
    }
    cur.pos += 1;
    cur.skip_ws();
    let mut fields = Vec::new();
    if cur.pos < cur.bytes.len() && cur.bytes[cur.pos] == b'}' {
        cur.pos += 1;
        cur.skip_ws();
        if cur.pos != cur.bytes.len() {
            return Err("trailing characters after JSON object".to_string());
        }
        return Ok(fields);
    }

    loop {
        cur.skip_ws();
        let entry_start = cur.pos;
        let key = cur.parse_string()?;
        cur.skip_ws();
        if cur.pos >= cur.bytes.len() || cur.bytes[cur.pos] != b':' {
            return Err("expected ':' after JSON object key".to_string());
        }
        cur.pos += 1;
        let value = cur.parse_value(1)?;
        let entry_end = cur.pos;
        fields.push(JsonField {
            key,
            value,
            raw_entry: &json[entry_start..entry_end],
        });
        cur.skip_ws();
        if cur.pos >= cur.bytes.len() {
            return Err("unterminated JSON object".to_string());
        }
        match cur.bytes[cur.pos] {
            b',' => {
                cur.pos += 1;
                // Strictly require another entry after ',' (rejects trailing comma).
            }
            b'}' => {
                cur.pos += 1;
                cur.skip_ws();
                if cur.pos != cur.bytes.len() {
                    return Err("trailing characters after JSON object".to_string());
                }
                return Ok(fields);
            }
            _ => return Err("expected ',' or '}' in JSON object".to_string()),
        }
    }
}

fn take_unique_str<'a>(fields: &'a [JsonField<'a>], key: &str) -> Result<Option<&'a str>, String> {
    let mut found: Option<&'a str> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match &f.value {
                JsonValue::Str(s) => found = Some(s.as_str()),
                _ => return Err(format!("'{}' must be a JSON string", key)),
            }
        }
    }
    Ok(found)
}

fn take_unique_u64(fields: &[JsonField<'_>], key: &str) -> Result<Option<u64>, String> {
    let mut found: Option<u64> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match &f.value {
                JsonValue::Num(raw) => {
                    if !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("'{}' must be a non-negative integer", key));
                    }
                    let v = raw
                        .parse::<u64>()
                        .map_err(|_| format!("'{}' integer overflow", key))?;
                    found = Some(v);
                }
                _ => return Err(format!("'{}' must be an unsigned integer", key)),
            }
        }
    }
    Ok(found)
}

fn take_unique_nullable_str<'a>(
    fields: &'a [JsonField<'a>],
    key: &str,
) -> Result<Option<&'a str>, String> {
    let mut seen = false;
    let mut found: Option<&'a str> = None;
    for f in fields {
        if f.key == key {
            if seen {
                return Err(format!("duplicate '{}' field", key));
            }
            seen = true;
            match &f.value {
                JsonValue::Str(s) => found = Some(s.as_str()),
                JsonValue::Null => found = None,
                _ => return Err(format!("'{}' must be a JSON string or null", key)),
            }
        }
    }
    Ok(found)
}

fn take_unique_bool(fields: &[JsonField<'_>], key: &str) -> Result<Option<bool>, String> {
    let mut found: Option<bool> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{}' field", key));
            }
            match f.value {
                JsonValue::Bool(b) => found = Some(b),
                _ => return Err(format!("'{}' must be a JSON boolean", key)),
            }
        }
    }
    Ok(found)
}

/// Zero-dependency top-level JSON object string extractor (rejects substring spoofing in params/id).
fn extract_top_level_json_string(json: &str, target_key: &str) -> Option<String> {
    let fields = parse_top_level_json_object(json).ok()?;
    take_unique_str(&fields, target_key).ok()?.map(str::to_string)
}

fn parse_payment_rail_slug(s: &str) -> Result<PaymentRail, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mastercoin-plonky3-private" => Ok(PaymentRail::MastercoinPlonky3Private),
        "mastercoin-shielded" | "shielded" => Ok(PaymentRail::MastercoinShieldedPool),
        "mastercoin-qsb" | "qsb" => Ok(PaymentRail::MastercoinQsb),
        "bitcoin-l1" | "btc" => Ok(PaymentRail::BitcoinL1),
        "bitcoin-lightning" | "lightning" | "ln" => Ok(PaymentRail::BitcoinLightning),
        "monero" | "xmr" => Ok(PaymentRail::Monero),
        "evm" | "eth" | "arbitrum" => Ok(PaymentRail::Evm),
        "solana" | "sol" => Ok(PaymentRail::Solana),
        "dogecoin" | "doge" => Ok(PaymentRail::Dogecoin),
        "bitcoin-cash" | "bch" => Ok(PaymentRail::BitcoinCash),
        "dash" => Ok(PaymentRail::Dash),
        "zcash-transparent" | "zec" => Ok(PaymentRail::ZcashTransparent),
        other => Err(format!("unsupported from_rail '{other}'")),
    }
}

fn take_unique_u128_str_or_num(fields: &[JsonField<'_>], key: &str) -> Result<Option<u128>, String> {
    let mut found: Option<u128> = None;
    for f in fields {
        if f.key == key {
            if found.is_some() {
                return Err(format!("duplicate '{key}' field"));
            }
            let parsed = match &f.value {
                JsonValue::Str(s) => s
                    .trim()
                    .parse::<u128>()
                    .map_err(|_| format!("'{key}' must be an unsigned integer"))?,
                JsonValue::Num(raw) => raw
                    .trim()
                    .parse::<u128>()
                    .map_err(|_| format!("'{key}' must be an unsigned integer"))?,
                _ => return Err(format!("'{key}' must be a JSON string or unsigned integer")),
            };
            found = Some(parsed);
        }
    }
    Ok(found)
}

/// Handle `POST /api/v1/exchange/quote` with strict top-level JSON parsing (rejects duplicate keys).
pub fn handle_easy_exchange_quote(body: &str, cfg: &DesktopConfig) -> Result<String, String> {
    let fields = parse_top_level_json_object(body)?;
    let from_rail_s = take_unique_str(&fields, "from_rail")?
        .unwrap_or("mastercoin-shielded");
    let from_rail = parse_payment_rail_slug(from_rail_s)?;
    let from_asset = take_unique_str(&fields, "from_asset")?
        .unwrap_or("sUSDT")
        .to_string();
    let amount_atomic = take_unique_u128_str_or_num(&fields, "amount_atomic")?
        .ok_or_else(|| "missing amount_atomic".to_string())?;
    let destination_input = take_unique_str(&fields, "destination_input")?
        .ok_or_else(|| "missing destination_input".to_string())?
        .to_string();
    let preset_s = take_unique_str(&fields, "preset")?.unwrap_or("lowest_cost_private");
    let preset = ExchangePreset::parse(preset_s).map_err(|e| e.to_string())?;
    let user_has_zero_native_gas = take_unique_bool(&fields, "user_has_zero_native_gas")?
        .unwrap_or(true);
    let l1_fee_rate_u128 = take_unique_u128_str_or_num(&fields, "l1_fee_rate_sat_vb")?.unwrap_or(10);
    let l1_fee_rate_sat_vb = u64::try_from(l1_fee_rate_u128)
        .map_err(|_| "l1_fee_rate_sat_vb overflows u64".to_string())?;
    if l1_fee_rate_sat_vb == 0 || l1_fee_rate_sat_vb > MAX_L1_FEE_RATE_SAT_VB {
        return Err(format!(
            "l1_fee_rate_sat_vb must be in 1..={MAX_L1_FEE_RATE_SAT_VB}"
        ));
    }
    let batch_u128 = take_unique_u128_str_or_num(&fields, "batch_participants")?.unwrap_or(256);
    let batch_participants = u32::try_from(batch_u128)
        .map_err(|_| "batch_participants overflows u32".to_string())?;
    if batch_participants == 0 || batch_participants > MAX_BATCH_PARTICIPANTS {
        return Err(format!(
            "batch_participants must be in 1..={MAX_BATCH_PARTICIPANTS}"
        ));
    }

    let maker_endpoints_opt = take_unique_str(&fields, "maker_endpoints")?;
    let candidates = match maker_endpoints_opt {
        Some(csv) if !csv.trim().is_empty() => crate::swap_bridge::fetch_exchange_candidates(
            csv,
            cfg,
            from_rail,
            l1_fee_rate_sat_vb,
        )?,
        _ => Vec::new(),
    };

    let source_network = match cfg.network.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => NetworkClass::Mainnet,
        _ => NetworkClass::Testnet,
    };
    let req = EasyExchangeRequest {
        from_rail,
        from_asset,
        amount_atomic,
        destination_input,
        source_network,
        preset,
        user_has_zero_native_gas,
        tor_socks5_ready: cfg.socks5_proxy.is_some(),
        l1_fee_rate_sat_vb,
        batch_participants,
        max_privacy_overhead_bps: DEFAULT_MAX_PRIVACY_OVERHEAD_BPS,
    };
    let plan = plan_easy_exchange(&req, &candidates).map_err(|e| e.to_string())?;
    Ok(plan.to_json())
}

#[cfg(test)]
mod tests {
    use super::*;

    // MSC-HIGH-06 test shims: shadow `spawn_desktop_server` / `http_forward`
    // so existing tests transparently authenticate to the desktop server
    // (addresses of mock backends are not in the registry and pass through
    // unauthenticated, exactly as before).
    fn desktop_token_registry()
    -> &'static std::sync::Mutex<std::collections::HashMap<SocketAddr, String>> {
        static REG: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<SocketAddr, String>>,
        > = std::sync::OnceLock::new();
        REG.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
    }

    fn spawn_desktop_server(cfg: DesktopConfig) -> Result<RunningDesktopServer, String> {
        let srv = super::spawn_desktop_server(cfg)?;
        if let Ok(mut reg) = desktop_token_registry().lock() {
            reg.insert(srv.listen_addr, srv.session_token().to_string());
        }
        Ok(srv)
    }

    fn http_forward(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let token = desktop_token_registry()
            .lock()
            .ok()
            .and_then(|reg| reg.get(&addr).cloned());
        match token {
            Some(tok) => {
                let auth = format!("Bearer {}", tok);
                let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
                headers.push(("Authorization", auth.as_str()));
                super::http_forward(addr, method, path, &headers, body)
            }
            None => super::http_forward(addr, method, path, extra_headers, body),
        }
    }

    fn read_mock_http_request(s: &mut TcpStream) -> String {
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let mut raw = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let mut header_end: Option<usize> = None;
        let mut expected_total: Option<usize> = None;
        while raw.len() < 65_536 {
            match s.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                            let hend = pos + 4;
                            header_end = Some(hend);
                            let cl = String::from_utf8_lossy(&raw[..hend])
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            expected_total = Some(hend + cl);
                        }
                    }
                    if let Some(total) = expected_total {
                        if raw.len() >= total {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn spawn_mock_http(expected_auth: Option<&'static str>, resp_body: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..8 {
                if let Ok((mut s, _)) = listener.accept() {
                    let req = read_mock_http_request(&mut s);
                    let ok = match expected_auth {
                        Some(tok) => req.contains(&format!("Authorization: Bearer {}", tok)),
                        None => true,
                    };
                    let (status, body) = if ok {
                        ("200 OK", resp_body)
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#)
                    };
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(raw.as_bytes());
                }
            }
        });
        addr
    }

    fn spawn_echo_shielded_mock(expected_auth: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..8 {
                if let Ok((mut s, _)) = listener.accept() {
                    let req = read_mock_http_request(&mut s);
                    let ok = req.contains(&format!("Authorization: Bearer {}", expected_auth));
                    let req_line = req.lines().next().unwrap_or("");
                    let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    let (status, body) = if ok {
                        (
                            "200 OK",
                            format!(
                                "{{\"ok\":true,\"line\":\"{}\",\"received\":{}}}",
                                req_line,
                                if req_body.is_empty() { "{}" } else { req_body }
                            ),
                        )
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string())
                    };
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(raw.as_bytes());
                }
            }
        });
        addr
    }

    #[test]
    fn server_waits_for_a_request_that_arrives_in_pieces() {
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..DesktopConfig::default()
        };
        let srv = spawn_desktop_server(cfg).unwrap();
        let mut s = TcpStream::connect(srv.listen_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // Let the server accept and start reading before each piece arrives.
        let host_line = format!("Host: {}\r\n\r\n", srv.listen_addr);
        for piece in ["GET /styles.css HTTP/1.1\r\n", host_line.as_str()] {
            thread::sleep(Duration::from_millis(200));
            s.write_all(piece.as_bytes()).unwrap();
        }
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
    }

    #[test]
    fn desktop_api_requires_session_token_and_pinned_host() {
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..DesktopConfig::default()
        };
        let srv = spawn_desktop_server(cfg).unwrap();
        assert_eq!(srv.session_token().len(), 64);
        assert_eq!(srv.bootstrap_token().len(), 64);
        assert_ne!(srv.bootstrap_token(), srv.session_token());
        assert_eq!(
            srv.bootstrap_url(),
            format!("http://{}/?bootstrap={}", srv.listen_addr, srv.bootstrap_token())
        );

        let send_raw = |raw: &str| -> String {
            let mut s = TcpStream::connect(srv.listen_addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        // Health is exempt (liveness).
        let (st, _) = super::http_forward(srv.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);

        // No token -> 401.
        let (st, _) =
            super::http_forward(srv.listen_addr, "GET", "/api/v1/wallet/setup", &[], None).unwrap();
        assert_eq!(st, 401);

        // Wrong token -> 401.
        let (st, _) = super::http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/wallet/setup",
            &[("Authorization", "Bearer 0000000000000000000000000000000000000000000000000000000000000000")],
            None,
        )
        .unwrap();
        assert_eq!(st, 401);

        // Bootstrap token is NOT a session token and must not authenticate /api/v1/*.
        let boot_bearer = format!("Bearer {}", srv.bootstrap_token());
        let (st, _) = super::http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/wallet/setup",
            &[("Authorization", boot_bearer.as_str())],
            None,
        )
        .unwrap();
        assert_eq!(st, 401);
        let (st, _) = super::http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/wallet/setup",
            &[("X-Mastercoin-Session", srv.bootstrap_token())],
            None,
        )
        .unwrap();
        assert_eq!(st, 401);

        // Correct session token via Bearer and via X-Mastercoin-Session -> not 401.
        let auth = format!("Bearer {}", srv.session_token());
        let (st, _) = super::http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/wallet/setup",
            &[("Authorization", auth.as_str())],
            None,
        )
        .unwrap();
        assert_ne!(st, 401);
        let (st, _) = super::http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/wallet/setup",
            &[("X-Mastercoin-Session", srv.session_token())],
            None,
        )
        .unwrap();
        assert_ne!(st, 401);

        // MSC-HIGH-06: unauthenticated GET / and GET /index.html MUST NOT mint Set-Cookie.
        for path in ["/", "/index.html"] {
            let resp = send_raw(&format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                path, srv.listen_addr
            ));
            assert!(resp.starts_with("HTTP/1.1 200"), "path {path} got: {resp}");
            assert!(
                !resp.to_ascii_lowercase().contains("set-cookie:"),
                "unauthenticated GET {path} must never mint Set-Cookie: {resp}"
            );
        }

        // Invalid / empty / duplicate / session-as-bootstrap attempts fail with 401,
        // emit no Set-Cookie, and do not consume the valid bootstrap token.
        for bad_target in [
            "/?bootstrap=".to_string(),
            "/?bootstrap=0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            format!("/?bootstrap={}", srv.session_token()),
            format!(
                "/?bootstrap={}&bootstrap={}",
                srv.bootstrap_token(),
                srv.bootstrap_token()
            ),
            "/index.html?bootstrap=wrong".to_string(),
        ] {
            let resp = send_raw(&format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                bad_target, srv.listen_addr
            ));
            assert!(resp.starts_with("HTTP/1.1 401"), "target {bad_target} got: {resp}");
            assert!(
                !resp.to_ascii_lowercase().contains("set-cookie:"),
                "failed bootstrap must never mint Set-Cookie: {resp}"
            );
        }

        // Cross-site / cross-origin bootstrap request is rejected with 403 and does not consume token.
        let cross_site = send_raw(&format!(
            "GET /?bootstrap={} HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
            srv.bootstrap_token(),
            srv.listen_addr
        ));
        assert!(cross_site.starts_with("HTTP/1.1 403"), "got: {cross_site}");
        assert!(!cross_site.to_ascii_lowercase().contains("set-cookie:"));

        // Valid one-time bootstrap exchange returns 303 -> / with HttpOnly SameSite=Strict cookie.
        let boot_resp = send_raw(&format!(
            "GET /?bootstrap={} HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Site: none\r\nConnection: close\r\n\r\n",
            srv.bootstrap_token(),
            srv.listen_addr
        ));
        assert!(boot_resp.starts_with("HTTP/1.1 303"), "got: {boot_resp}");
        assert!(boot_resp.contains("Location: /\r\n"), "got: {boot_resp}");
        assert!(
            boot_resp.contains("Referrer-Policy: no-referrer\r\n"),
            "got: {boot_resp}"
        );
        assert!(
            boot_resp.contains("Set-Cookie: mastercoin_session="),
            "got: {boot_resp}"
        );
        assert!(boot_resp.contains("HttpOnly"), "got: {boot_resp}");
        assert!(boot_resp.contains("SameSite=Strict"), "got: {boot_resp}");

        // Cookie minted by bootstrap authenticates API calls.
        let cookie_pair = boot_resp
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: "))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_string();
        let (st, _) = super::http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/wallet/setup",
            &[("Cookie", cookie_pair.as_str())],
            None,
        )
        .unwrap();
        assert_ne!(st, 401);

        // Replaying the same bootstrap token on / or /index.html MUST fail closed (401, no cookie).
        for replay_path in ["/", "/index.html"] {
            let replay = send_raw(&format!(
                "GET {}?bootstrap={} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                replay_path,
                srv.bootstrap_token(),
                srv.listen_addr
            ));
            assert!(
                replay.starts_with("HTTP/1.1 401"),
                "replayed bootstrap on {replay_path} must fail with 401, got: {replay}"
            );
            assert!(
                !replay.to_ascii_lowercase().contains("set-cookie:"),
                "replayed bootstrap must never mint Set-Cookie: {replay}"
            );
        }

        // Missing Host -> 403; loopback Host on the wrong port -> 403.
        for raw in [
            "GET /api/v1/health HTTP/1.1\r\nConnection: close\r\n\r\n".to_string(),
            "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:9\r\nConnection: close\r\n\r\n"
                .to_string(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                .to_string(),
        ] {
            let resp = send_raw(&raw);
            assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");
        }
    }

    #[test]
    fn wallet_backup_guard_sets_0600_and_rolls_back_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "mastercoin-desktop-bak-guard-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("signet-shielded.mcw");
        let bak_path = dir.join("signet-shielded.mcw.bak");

        // Start with loose 0644 permissions on Unix to verify backup staging tightens to 0600.
        std::fs::write(&wallet_path, b"original-encrypted-mcw-payload").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&wallet_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // 1. Uncommitted guard rolls back atomically on Drop (even over a partial replacement file).
        {
            let _guard = WalletBackupGuard::stage(&wallet_path).unwrap();
            assert!(!wallet_path.exists(), "wallet should be moved aside to .bak");
            assert!(bak_path.is_file(), ".bak should exist after stage");
            assert_eq!(
                std::fs::read(&bak_path).unwrap(),
                b"original-encrypted-mcw-payload"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&bak_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, ".bak must have 0600 permissions, got {:o}", mode);
            }
            // Simulate a half-written new wallet created before import failure.
            std::fs::write(&wallet_path, b"corrupt-partial-import").unwrap();
        }
        assert!(
            !bak_path.exists(),
            ".bak must be renamed back to wallet_path on rollback"
        );
        assert_eq!(
            std::fs::read(&wallet_path).unwrap(),
            b"original-encrypted-mcw-payload"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&wallet_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "restored wallet must retain 0600 permissions, got {:o}",
                mode
            );
        }

        // 2. Committed guard removes .bak and preserves the newly imported wallet.
        {
            let mut guard = WalletBackupGuard::stage(&wallet_path).unwrap();
            assert!(bak_path.is_file());
            std::fs::write(&wallet_path, b"new-imported-mcw-payload").unwrap();
            guard.commit();
            assert!(!bak_path.exists(), ".bak must be removed on commit");
        }
        assert_eq!(
            std::fs::read(&wallet_path).unwrap(),
            b"new-imported-mcw-payload"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wallet_import_restores_0600_backup_on_spawn_failure() {
        let dir = std::env::temp_dir().join(format!(
            "mastercoin-desktop-import-rollback-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("signet-shielded.mcw");
        let bak_path = dir.join("signet-shielded.mcw.bak");
        std::fs::write(&wallet_path, b"existing-encrypted-mcw1-wallet-bytes").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&wallet_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Force deterministic failure inside spawn_shielded_wallet_child (.onion pool without SOCKS5)
        // AFTER atomic backup staging, verifying rollback restores the original wallet with 0600 mode.
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            shielded_addr: "127.0.0.1:1".parse().unwrap(),
            shielded_wallet_file: Some(wallet_path.clone()),
            pool_addr: "invalid.onion:18700".to_string(),
            socks5_proxy: None,
            ..DesktopConfig::default()
        };
        let srv = spawn_desktop_server(cfg).unwrap();

        let body = r#"{
            "passphrase": "strong-local-passphrase",
            "confirm_overwrite": true,
            "recovery_phrase": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        }"#;
        let (st, resp) =
            http_forward(srv.listen_addr, "POST", "/api/v1/wallet/import", &[], Some(body)).unwrap();
        assert_eq!(st, 500, "expected spawn failure 500, got {st}: {resp}");

        assert!(
            !bak_path.exists(),
            ".bak must not be left behind after import failure rollback"
        );
        assert_eq!(
            std::fs::read(&wallet_path).unwrap(),
            b"existing-encrypted-mcw1-wallet-bytes",
            "original wallet bytes must be preserved on import failure"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&wallet_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "rolled-back wallet must have 0600 permissions, got {:o}",
                mode
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_loopback_addresses() {
        let mut cfg = DesktopConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.listen_addr = "0.0.0.0:8080".parse().unwrap();
        assert!(cfg.validate().is_err());

        let mut cfg2 = DesktopConfig::default();
        cfg2.shielded_addr = "192.168.1.50:18710".parse().unwrap();
        assert!(cfg2.validate().is_err());

        let mut cfg3 = DesktopConfig::default();
        cfg3.sponsor_addr = "10.0.0.1:8090".parse().unwrap();
        assert!(cfg3.validate().is_err());

        let mut cfg4 = DesktopConfig::default();
        cfg4.socks5_proxy = Some("192.168.1.2:9050".parse().unwrap());
        assert!(cfg4.validate().is_err());

        cfg4.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());
        assert!(cfg4.validate().is_ok());
    }

    #[test]
    fn shielded_send_defaults_to_shuffled_epoch_batching() {
        // Missing batched key -> prepends "batched":true so downstream flat parsers see it first
        let patched = ensure_batched_default(r#"{"asset_id":1,"amount":100}"#).unwrap();
        assert_eq!(patched, r#"{"batched":true,"asset_id":1,"amount":100}"#);

        // Memo or nested object containing "batched":false MUST NOT shadow prepended top-level batched:true
        let memo_spoof =
            ensure_batched_default(r#"{"asset_id":1,"memo":"not \"batched\":false"}"#).unwrap();
        assert!(memo_spoof.starts_with(r#"{"batched":true,"#));
        let nested_spoof =
            ensure_batched_default(r#"{"meta":{"batched":false},"asset_id":1}"#).unwrap();
        assert!(nested_spoof.starts_with(r#"{"batched":true,"#));

        // Explicit top-level batched:false is respected and promoted to front
        let explicit =
            ensure_batched_default(r#"{"asset_id":1,"amount":100,"batched":false}"#).unwrap();
        assert_eq!(explicit, r#"{"batched":false,"asset_id":1,"amount":100}"#);

        // Escaped key \u0062atched is decoded properly as "batched"
        let escaped_key = ensure_batched_default(r#"{"\u0062atched":false,"asset_id":1}"#).unwrap();
        assert_eq!(escaped_key, r#"{"batched":false,"asset_id":1}"#);

        // Key with trailing unicode space is distinct from "batched" -> batched:true prepended!
        let spaced_key =
            ensure_batched_default(r#"{"batched\u0020":true,"asset_id":1}"#).unwrap();
        assert!(spaced_key.starts_with(r#"{"batched":true,"#));

        // Non-boolean batched values, duplicate batched keys, malformed JSON MUST be rejected
        assert!(ensure_batched_default(r#"{"asset_id":1,"batched":null}"#).is_err());
        assert!(ensure_batched_default(r#"{"asset_id":1,"batched":"true"}"#).is_err());
        assert!(ensure_batched_default(r#"{"asset_id":1,"batched":1}"#).is_err());
        assert!(ensure_batched_default(r#"{"batched":false,"batched":true}"#).is_err());
        assert!(ensure_batched_default(r#"{"asset_id":1,}"#).is_err());
        assert!(ensure_batched_default(r#"{,"asset_id":1}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":[1}}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":GARBAGE}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":"\u12" ,"batched":false}"#).is_err());
        assert!(ensure_batched_default(r#"{"a":1}{}"#).is_err());
        assert!(ensure_batched_default("[]").is_err());
    }

    #[test]
    fn validate_cover_body_defaults_and_rejects_malformed_inputs() {
        assert_eq!(validate_cover_body("").unwrap(), r#"{"asset_id":1}"#);
        assert_eq!(validate_cover_body("{}").unwrap(), r#"{"asset_id":1}"#);
        assert_eq!(
            validate_cover_body(r#"{"asset_id":31}"#).unwrap(),
            r#"{"asset_id":31}"#
        );
        assert_eq!(
            validate_cover_body(r#"{"asset_id":0}"#).unwrap(),
            r#"{"asset_id":0}"#
        );
        assert!(validate_cover_body("not-json").is_err());
        assert!(validate_cover_body(r#"{"asset_id":-1}"#).is_err());
        assert!(validate_cover_body(r#"{"asset_id":"1"}"#).is_err());
        assert!(validate_cover_body(r#"{"asset_id":4294967296}"#).is_err());
        assert!(validate_cover_body(r#"{"asset_id":1,"asset_id":2}"#).is_err());
    }

    #[test]
    fn desktop_shell_private_commerce_routes_batched_send_cover_and_ephemeral_escrow() {
        let mock_proxy = spawn_mock_http(None, r#"{"result":{"omnicoreversion":"0.12.0.1"}}"#);
        let mock_shielded = spawn_echo_shielded_mock("cafebabe");
        let mock_sponsor = spawn_mock_http(None, r#"{"ok":true}"#);

        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock_proxy,
            proxy_api_key: None,
            shielded_addr: mock_shielded,
            shielded_token_hex: Some("cafebabe".to_string()),
            sponsor_addr: mock_sponsor,
            socks5_proxy: Some("127.0.0.1:9050".parse().unwrap()),
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Health advertises private-by-default commerce and Tor SOCKS5 config
        let (st, health) = http_forward(srv.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"commerce_default_privacy\":\"shielded_pq_epoch_batched\""));
        assert!(health.contains("\"tor_socks5\":{\"configured\":true"));

        // 2. POST /api/v1/shielded/send automatically prepends "batched":true
        let (st, send_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[],
            Some(r#"{"asset_id":1,"amount":500,"memo":"private invoice"}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(send_resp.contains(r#""received":{"batched":true,"#), "got: {send_resp}");

        // 3. POST /api/v1/shielded/cover normalizes missing asset_id to 1 and rejects garbage
        let (st, cover_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/cover",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(cover_resp.contains("POST /wallet/cover HTTP/1.1"), "got: {cover_resp}");
        assert!(cover_resp.contains(r#""received":{"asset_id":1}"#), "got: {cover_resp}");

        let (st_bad_cover, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/cover",
            &[],
            Some("not-json"),
        )
        .unwrap();
        assert_eq!(st_bad_cover, 400);

        // 4. POST /api/v1/commerce/private-escrow produces unlinkable per-trade P2SH sessions
        // Valid secp256k1 compressed pubkeys for private keys 1, 2, 3
        let pk1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pk2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let pk3 = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
        let req_body = format!(
            r#"{{"buyer_pubkey":"{}","seller_pubkey":"{}","agent_pubkey":"{}","property_id":1,"amount":25000000,"network":"regtest"}}"#,
            pk1, pk2, pk3
        );
        let (st1, esc1) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&req_body),
        )
        .unwrap();
        assert_eq!(st1, 200, "esc1: {esc1}");
        assert!(esc1.contains("\"static_keys_exposed_on_l1\":false"));
        assert!(esc1.contains("\"blinded_receipt_commitment\":\""));
        assert!(!esc1.contains(pk1));
        assert!(!esc1.contains(pk2));
        assert!(!esc1.contains(pk3));

        let (st2, esc2) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&req_body),
        )
        .unwrap();
        assert_eq!(st2, 200);
        // Fresh OS CSPRNG nonce makes every call produce a distinct P2SH address
        let addr1 = extract_top_level_json_string(&esc1, "p2sh_address").unwrap();
        let addr2 = extract_top_level_json_string(&esc2, "p2sh_address").unwrap();
        assert_ne!(addr1, addr2);

        // Zero trade_nonce, duplicate pubkeys, malformed property_id/amount/network -> 400
        let zero_nonce_req = format!(
            r#"{{"buyer_pubkey":"{}","seller_pubkey":"{}","agent_pubkey":"{}","trade_nonce":"{}"}}"#,
            pk1,
            pk2,
            pk3,
            "00".repeat(32)
        );
        let (st_zero, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&zero_nonce_req),
        )
        .unwrap();
        assert_eq!(st_zero, 400);

        let dup_req = format!(
            r#"{{"buyer_pubkey":"{}","seller_pubkey":"{}","agent_pubkey":"{}"}}"#,
            pk1, pk1, pk3
        );
        let (st_dup, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&dup_req),
        )
        .unwrap();
        assert_eq!(st_dup, 400);

        // Malformed optional fields MUST return 400 (never silently substitute defaults!)
        for bad_opt in [
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","property_id":-1}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","amount":99999999999999999999999}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","amount":"25000000"}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","network":123}}"#),
            format!(r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","trade_nonce":123}}"#),
        ] {
            let (st_bad, body_bad) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/commerce/private-escrow",
                &[],
                Some(&bad_opt),
            )
            .unwrap();
            assert_eq!(st_bad, 400, "expected 400 for {bad_opt}, got {body_bad}");
        }

        // Control chars in error messages MUST be RFC 8259 escaped
        let bad_net = format!(
            r#"{{"buyer_pubkey":"{pk1}","seller_pubkey":"{pk2}","agent_pubkey":"{pk3}","network":"bad\r\tnet"}}"#
        );
        let (st_ctrl, body_ctrl) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/private-escrow",
            &[],
            Some(&bad_net),
        )
        .unwrap();
        assert_eq!(st_ctrl, 400);
        assert!(parse_top_level_json_object(&body_ctrl).is_ok(), "invalid JSON error: {body_ctrl}");

        srv.stop();
    }

    #[test]
    fn desktop_shell_serves_ui_health_and_bridges_all_three_daemons() {
        let mock_proxy = spawn_mock_http(None, r#"{"result":{"omnicoreversion":"0.12.0.1"}}"#);
        let mock_shielded = spawn_mock_http(
            Some("deadbeef"),
            r#"{"balances":{"1":500000000},"owned_note_count":2}"#,
        );
        let mock_sponsor = spawn_mock_http(
            None,
            r#"{"ok":true,"available_utxos":4,"fee_rate_sat_vb":5}"#,
        );

        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock_proxy,
            proxy_api_key: None,
            shielded_addr: mock_shielded,
            shielded_token_hex: Some("deadbeef".to_string()),
            sponsor_addr: mock_sponsor,
            socks5_proxy: None,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Embedded UI assets
        let (st, html) = http_forward(srv.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("Mastercoin Desktop"));
        assert!(html.contains("cm-bond-addr"));
        assert!(html.contains("cm-bal-addr"));

        let (st, css) = http_forward(srv.listen_addr, "GET", "/styles.css", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(css.contains("--bg:"));

        let (st, js) = http_forward(srv.listen_addr, "GET", "/app.js", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(js.contains("/api/v1/health"));

        // 2. Unified health check
        let (st, health) = http_forward(srv.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"reachable\":true"));
        assert!(health.contains("\"token_configured\":true"));

        // 3. Shielded bridge attaches server-side Bearer token
        let (st, bal) =
            http_forward(srv.listen_addr, "GET", "/api/v1/shielded/balance", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(bal.contains("500000000"));

        // 4. Commerce bridge
        let (st, sp) =
            http_forward(srv.listen_addr, "GET", "/api/v1/commerce/status", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(sp.contains("\"available_utxos\":4"));

        // 4b. Opt-in MSC (#1) operator bond & live balance proxy routes
        let (st, js) = http_forward(srv.listen_addr, "GET", "/app.js", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(js.contains("/api/v1/commerce/operator-bond?address="));
        assert!(js.contains("/api/v1/commerce/balance?address="));
        assert!(js.contains("&property="), "balance lookup must use mastercoin-sponsor's property= param");
        assert!(!js.contains("&property_id="), "balance lookup must not send property_id=");

        let (st, bond_resp) = http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/commerce/operator-bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&capacity_bps=2500",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(bond_resp.contains("\"ok\":true"));

        let (st, bal_resp) = http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/commerce/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&property=1",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(bal_resp.contains("\"ok\":true"));

        // Invalid query chars (DEL / non-ASCII) MUST be rejected with 400
        for bad_path in [
            "/api/v1/commerce/operator-bond?address=abc\x7fdef",
            "/api/v1/commerce/balance?address=abc\u{0080}def",
        ] {
            let (st_bad, _) = http_forward(srv.listen_addr, "GET", bad_path, &[], None).unwrap();
            assert_eq!(st_bad, 400, "expected 400 for invalid query in {bad_path}");
        }

        // 5. L1 read-only allowlist blocks wallet RPCs, allows omni_getinfo + Phase 3 read-only RPCs
        let (st, denied) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/l1/rpc",
            &[],
            Some(r#"{"jsonrpc":"1.0","id":1,"method":"omni_send","params":[]}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(denied.contains("allowlist"));

        for allowed_method in [
            "omni_getinfo",
            "omni_getbalance",
            "omni_getpegstatus",
            "omni_getnonfungibletokens",
            "omni_getnonfungibletokendata",
        ] {
            let rpc_body = format!(
                r#"{{"jsonrpc":"1.0","id":1,"method":"{}","params":[]}}"#,
                allowed_method
            );
            let (st, ok_rpc) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/l1/rpc",
                &[],
                Some(&rpc_body),
            )
            .unwrap();
            assert_eq!(st, 200, "expected 200 for {allowed_method}");
            assert!(ok_rpc.contains("0.12.0.1"));
        }

        // 6. Substring-spoofed L1 allowlist bypass MUST be rejected
        let (st, spoofed) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/l1/rpc",
            &[],
            Some(r#"{"jsonrpc":"1.0","id":"omni_getinfo","method":"omni_send","params":["omni_getinfo"]}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(spoofed.contains("allowlist"));

        // 7. Cross-origin CSRF & non-JSON POST on shielded spend MUST be rejected
        let (st, csrf_origin) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[("Origin", "https://evil.example")],
            Some(r#"{"asset_id":1,"amount":100}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(csrf_origin.contains("cross-origin"));

        let (st, csrf_site) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[("Sec-Fetch-Site", "cross-site")],
            Some(r#"{"asset_id":1,"amount":100}"#),
        )
        .unwrap();
        assert_eq!(st, 403);
        assert!(csrf_site.contains("cross-site"));

        // Raw non-JSON POST (simple CORS request without preflight) MUST be rejected
        {
            let mut raw_stream = TcpStream::connect(srv.listen_addr).unwrap();
            let raw_req = format!(
                "POST /api/v1/shielded/send HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                srv.listen_addr
            );
            raw_stream.write_all(raw_req.as_bytes()).unwrap();
            let mut raw_resp = String::new();
            raw_stream.read_to_string(&mut raw_resp).unwrap();
            assert!(raw_resp.starts_with("HTTP/1.1 403"), "got: {raw_resp}");
        }

        // DNS-rebinding non-loopback Host header MUST be rejected
        {
            let mut raw_stream = TcpStream::connect(srv.listen_addr).unwrap();
            let raw_req = "GET /api/v1/health HTTP/1.1\r\nHost: attacker.example:8080\r\nConnection: close\r\n\r\n";
            raw_stream.write_all(raw_req.as_bytes()).unwrap();
            let mut raw_resp = String::new();
            raw_stream.read_to_string(&mut raw_resp).unwrap();
            assert!(raw_resp.starts_with("HTTP/1.1 403"), "got: {raw_resp}");
        }

        srv.stop();
    }

    #[test]
    fn desktop_shell_private_wot_seeds_ingest_and_evaluate() {
        use mastercoin_escrow::private_receipt_commitment;
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::hash::sha256;

        let make_sk = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };

        let seed_sk = make_sk(51);
        let arbiter_sk = make_sk(52);
        let seller_sk = make_sk(53);
        let reviewer_eph_sk = make_sk(54);
        let nonce_sk = make_sk(55);

        let seed_hex = hex::encode(&seed_sk.compressed_pubkey());
        let arbiter_hex = hex::encode(&arbiter_sk.compressed_pubkey());
        let seller_hex = hex::encode(&seller_sk.compressed_pubkey());

        let mock = spawn_mock_http(None, r#"{"ok":true}"#);
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Add trusted root seed
        let (st, sum) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&format!(r#"{{"pubkey":"{seed_hex}","weight":100}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200, "seed: {sum}");
        assert!(sum.contains("\"trusted_seed_count\":1"), "got: {sum}");

        // 2. Ingest signed Seller IdentityCard
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Stealth Hardware".to_string(),
            Some("stealthhw99.onion:8080".to_string()),
            None,
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        let card_body = format!(
            r#"{{"kind":"card","version":1,"identity_pubkey":"{}","role":"seller","display_name":"Stealth Hardware","onion_endpoint":"stealthhw99.onion:8080","shielded_address_hash":null,"fee_bps":0,"bond_address":null,"created_at":1750000000,"signature":"{}"}}"#,
            seller_hex,
            hex::encode(&card.signature)
        );
        let (st, resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&card_body),
        )
        .unwrap();
        assert_eq!(st, 200, "card ingest: {resp}");
        assert!(resp.contains("\"identity_card_count\":1"), "got: {resp}");

        let (st, full_sum) =
            http_forward(srv.listen_addr, "GET", "/api/v1/commerce/wot/summary", &[], None)
                .unwrap();
        assert_eq!(st, 200);
        assert!(full_sum.contains(&seed_hex));
        assert!(full_sum.contains("Stealth Hardware"));

        // 3. Seed vouches for Arbiter (hop-1), Arbiter vouches for Seller (hop-2)
        let v_arb = WotAttestation::create_signed(
            &seed_sk,
            arbiter_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 100 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        let v_arb_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{seed_hex}","subject_pubkey":"{arbiter_hex}","role":"arbiter","action":"vouch","weight":100,"issued_at":1000,"signature":"{}"}}"#,
            hex::encode(&v_arb.signature)
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&v_arb_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        let v_sel = WotAttestation::create_signed(
            &arbiter_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_010,
            [0u8; 32],
        )
        .unwrap();
        let v_sel_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{arbiter_hex}","subject_pubkey":"{seller_hex}","role":"seller","action":"vouch","weight":100,"issued_at":1010,"signature":"{}"}}"#,
            hex::encode(&v_sel.signature)
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&v_sel_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        // 4. Ingest 2 blinded happy-path trade proofs signed by trusted seed
        for i in 1u8..=2 {
            let comm = private_receipt_commitment(
                &[i; 32],
                1,
                100_000_000,
                ReceiptOutcome::HappyPath,
                &[i + 20; 32],
            )
            .unwrap();
            let proof = BlindedTradeProof::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                1_020 + i as u64,
            )
            .unwrap();
            let p_body = format!(
                r#"{{"kind":"blinded_trade","subject_pubkey":"{seller_hex}","subject_role":"seller","counterparty_pubkey":"{seed_hex}","receipt_commitment":"{}","amount_tier":2,"outcome":"happy_path","issued_at":{},"signature":"{}"}}"#,
                hex::encode(&comm),
                1_020 + i as u64,
                hex::encode(&proof.signature)
            );
            let (st, r) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/commerce/wot/ingest",
                &[],
                Some(&p_body),
            )
            .unwrap();
            assert_eq!(st, 200, "trade ingest: {r}");
        }

        // 5. Ingest a blind-signed 5-star AnonymousReview issued by Arbiter
        let token_id = sha256(b"http-e2e-blind-token-1");
        let mut alpha = [0u8; 32];
        alpha[31] = 37;
        let mut beta = [0u8; 32];
        beta[31] = 71;
        let issuer_r = nonce_sk.compressed_pubkey();
        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &arbiter_sk.compressed_pubkey(),
            &seller_sk.compressed_pubkey(),
            WotRole::Seller,
            &token_id,
            &reviewer_eph_sk.compressed_pubkey(),
            &issuer_r,
            &alpha,
            &beta,
        )
        .unwrap();
        let blind_s =
            BlindReviewToken::issue_blind_signature(&arbiter_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            arbiter_sk.compressed_pubkey(),
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            token_id,
            reviewer_eph_sk.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        let rev = AnonymousReview::create_signed(
            &reviewer_eph_sk,
            tok.clone(),
            5,
            sha256(b"fast and private"),
            1_030,
        )
        .unwrap();
        let rev_body = format!(
            r#"{{"kind":"anonymous_review","issuer_pubkey":"{arbiter_hex}","subject_pubkey":"{seller_hex}","subject_role":"seller","token_id":"{}","reviewer_ephemeral_pubkey":"{}","blind_r":"{}","blind_s":"{}","rating":5,"comment_hash":"{}","issued_at":1030,"review_signature":"{}"}}"#,
            hex::encode(&token_id),
            hex::encode(&reviewer_eph_sk.compressed_pubkey()),
            hex::encode(&tok.blind_r),
            hex::encode(&tok.blind_s),
            hex::encode(&rev.comment_hash),
            hex::encode(&rev.review_signature)
        );
        let (st, r) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&rev_body),
        )
        .unwrap();
        assert_eq!(st, 200, "anon review ingest: {r}");

        // Duplicate blind review token MUST be rejected with 400
        let (st_dup, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&rev_body),
        )
        .unwrap();
        assert_eq!(st_dup, 400);

        // 6. Evaluate Seller: TRUSTED (score 60 = 50 hop2 + 10 receipts), 5.0 avg anon rating
        let (st, eval_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200, "eval: {eval_resp}");
        assert!(eval_resp.contains("\"verdict\":\"TRUSTED\""), "got: {eval_resp}");
        assert!(eval_resp.contains("\"score\":60"), "got: {eval_resp}");
        assert!(eval_resp.contains("\"wot_weighted_receipts\":2"), "got: {eval_resp}");
        assert!(eval_resp.contains("\"anon_rating_avg_tenths\":50"), "got: {eval_resp}");

        // 7. Forged signature card MUST return 400
        let forged_card = card_body.replace("Stealth Hardware", "Forged Shop");
        let (st_forged, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&forged_card),
        )
        .unwrap();
        assert_eq!(st_forged, 400);

        // 8. Seed revokes Seller -> verdict flips immediately to REVOKED (score 0)
        let revoke = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"fraud"),
            },
            2_000,
            [0u8; 32],
        )
        .unwrap();
        let revoke_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{seed_hex}","subject_pubkey":"{seller_hex}","role":"seller","action":"revoke","reason_hash":"{}","issued_at":2000,"signature":"{}"}}"#,
            hex::encode(&sha256(b"fraud")),
            hex::encode(&revoke.signature)
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&revoke_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, rev_eval) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(rev_eval.contains("\"verdict\":\"REVOKED\""), "got: {rev_eval}");
        assert!(rev_eval.contains("\"score\":0"), "got: {rev_eval}");

        srv.stop();
    }

    #[test]
    fn desktop_shell_persists_wot_store_and_roundtrips_passport_bundle() {
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::hash::sha256;

        let make_sk = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };
        let seed_sk = make_sk(31);
        let seller_sk = make_sk(32);
        let seed_pk = seed_sk.compressed_pubkey();
        let seller_pk = seller_sk.compressed_pubkey();
        let seed_hex = hex::encode(&seed_pk);
        let seller_hex = hex::encode(&seller_pk);

        let store_path = std::env::temp_dir().join(format!(
            "mastercoin-desktop-wot-persist-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&store_path);

        let mock = spawn_mock_http(None, r#"{"ok":true}"#);
        let cfg1 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            wot_store_path: Some(store_path.clone()),
            ..DesktopConfig::default()
        };
        let mut srv1 = spawn_desktop_server(cfg1).unwrap();

        // 1. Add trusted seed, ingest seller card + vouch on server 1
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&format!(r#"{{"pubkey":"{seed_hex}","weight":100}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);

        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Persist Seller".to_string(),
            None,
            None,
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        let card_body = format!(
            r#"{{"kind":"card","version":1,"identity_pubkey":"{}","role":"seller","display_name":"Persist Seller","onion_endpoint":null,"shielded_address_hash":null,"fee_bps":0,"bond_address":null,"created_at":1750000000,"signature":"{}"}}"#,
            seller_hex,
            hex::encode(&card.signature)
        );
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&card_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        let vouch = WotAttestation::create_signed(
            &seed_sk,
            seller_pk,
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            1_750_000_010,
            sha256(b"trusted-seller"),
        )
        .unwrap();
        let vouch_body = format!(
            r#"{{"kind":"attestation","issuer_pubkey":"{}","subject_pubkey":"{}","role":"seller","action":"vouch","weight":90,"note_hash":"{}","issued_at":1750000010,"signature":"{}"}}"#,
            seed_hex,
            seller_hex,
            hex::encode(&sha256(b"trusted-seller")),
            hex::encode(&vouch.signature)
        );
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&vouch_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        // 2. Export portable Passport Bundle from server 1
        let (st, passport_bundle) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/export-passport",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            passport_bundle.contains("\"schema\":\"mastercoin-wot-bundle-v1\""),
            "got: {passport_bundle}"
        );
        assert!(passport_bundle.contains("Persist Seller"), "got: {passport_bundle}");

        // Stop server 1 and verify persistence across restart on server 2
        srv1.stop();
        assert!(store_path.is_file(), "WOT store file must be persisted on disk");

        let cfg2 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            wot_store_path: Some(store_path.clone()),
            ..DesktopConfig::default()
        };
        let mut srv2 = spawn_desktop_server(cfg2).unwrap();
        let (st, eval_restarted) = http_forward(
            srv2.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            eval_restarted.contains("\"verdict\":\"TRUSTED\""),
            "restarted desktop server must preserve WOT score, got: {eval_restarted}"
        );
        srv2.stop();

        // 3. Import exported Passport Bundle into a brand-new server 3 (with seed added)
        let cfg3 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            proxy_api_key: None,
            shielded_addr: mock,
            shielded_token_hex: None,
            sponsor_addr: mock,
            socks5_proxy: None,
            wot_store_path: None,
            ..DesktopConfig::default()
        };
        let mut srv3 = spawn_desktop_server(cfg3).unwrap();
        let (st, _) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&format!(r#"{{"pubkey":"{seed_hex}","weight":100}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);

        let (st, ingest_bundle_resp) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/ingest",
            &[],
            Some(&passport_bundle),
        )
        .unwrap();
        assert_eq!(st, 200, "got: {ingest_bundle_resp}");
        assert!(
            ingest_bundle_resp.contains("\"accepted\":2"),
            "expected card + vouch accepted from Passport Bundle, got: {ingest_bundle_resp}"
        );

        let (st, eval_imported) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&format!(r#"{{"pubkey":"{seller_hex}","role":"seller"}}"#)),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            eval_imported.contains("\"verdict\":\"TRUSTED\""),
            "imported Passport Bundle must yield TRUSTED, got: {eval_imported}"
        );

        srv3.stop();
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn shielded_msc1_single_string_address_and_send_bridge() {
        let sp = "02".to_string() + &"ab".repeat(32);
        let xp = "cd".repeat(32);
        let mk = "ef".repeat(64);
        let canonical_msc1 = "msc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let sp_c = sp.clone();
        let xp_c = xp.clone();
        let mk_c = mk.clone();
        thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut s, _)) = listener.accept() {
                    let req = read_mock_http_request(&mut s);
                    let body = if req.starts_with("GET /wallet/address") {
                        format!(
                            "{{\"address\":\"{}\",\"spend_pk\":\"{}\",\"x25519_pk\":\"{}\",\"mlkem768_ek\":\"{}\"}}",
                            canonical_msc1, sp_c, xp_c, mk_c
                        )
                    } else if req.starts_with("POST /wallet/send") {
                        let ok_unified = req.contains(canonical_msc1)
                            && req.contains("\"address\":\"msc1")
                            && !req.contains("\"address\":\"msc1:")
                            && req.contains("\"batched\":true");
                        if ok_unified {
                            r#"{"ok":true,"tx_hash":"cafef00d"}"#.to_string()
                        } else {
                            r#"{"ok":false,"error":"decoded mismatch"}"#.to_string()
                        }
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.shielded_addr = mock_addr;
        cfg.shielded_token_hex = Some("aa".repeat(32));
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // GET /api/v1/shielded/address surfaces universal msc1... unified_address (Desktop <-> Qt parity)
        // and must NOT emit any desktop-only msc1_address format.
        let (st, addr_resp) =
            http_forward(srv.listen_addr, "GET", "/api/v1/shielded/address", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(
            addr_resp.contains(&format!("\"unified_address\":\"{}\"", canonical_msc1)),
            "got: {addr_resp}"
        );
        assert!(
            !addr_resp.contains("\"msc1_address\""),
            "desktop-only msc1_address must not be emitted: {addr_resp}"
        );

        // POST /api/v1/shielded/send forwards universal msc1... via "address" and preserves batched=true
        let msc1_send = format!(
            "{{\"address\":\"{}\",\"asset_id\":1,\"amount\":100000000,\"memo\":\"private\"}}",
            canonical_msc1
        );
        let (st, send_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[],
            Some(&msc1_send),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(send_resp.contains("cafef00d"), "got: {send_resp}");

        // Also works via "recipient" alias with universal msc1...
        let recip_send = format!(
            "{{\"recipient\":\"{}\",\"asset_id\":1,\"amount\":100000000,\"memo\":\"hi\"}}",
            canonical_msc1
        );
        let (st, send_resp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/send",
            &[],
            Some(&recip_send),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(send_resp.contains("cafef00d"), "got: {send_resp}");

        // Deprecated mscs1..., removed desktop-only msc1:..., mixed-case, and invalid-charset rejected with 400
        for bad in [
            r#"{"address":"mscs1qypzyg3zyg3zyg3zyg3zyg3","asset_id":1,"amount":100}"#,
            r#"{"address":"msc1:eyJzcGVuZF9wayI6IjAyIn0","asset_id":1,"amount":100}"#,
            r#"{"recipient":"msc1:eyJzcGVuZF9wayI6IjAyIn0","asset_id":1,"amount":100}"#,
            r#"{"address":"msc1AbCdEf","asset_id":1,"amount":100}"#,
            r#"{"address":"msc1notbech32!","asset_id":1,"amount":100}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/shielded/send",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }

        srv.stop();
    }

    #[test]
    fn qsb_live_rpc_endpoints_enforce_loopback_guards_and_zero_secret_audit() {
        let mut bad_cfg = DesktopConfig::default();
        bad_cfg.qsb_rpc_addr = Some("192.168.1.50:38332".parse().unwrap());
        assert!(bad_cfg.validate().is_err());

        let txid = "a".repeat(64);
        let txid_c = txid.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_rpc = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..5 {
                if let Ok((mut s, _)) = listener.accept() {
                    let req = read_mock_http_request(&mut s);
                    assert!(req.contains("Authorization: Basic "));
                    assert!(req.contains("POST /wallet/qsb_signet "));
                    let body = if req.contains("qsbpoolstatus") {
                        r#"{"result":{"ready":3,"target":4,"running":true},"error":null}"#
                            .to_string()
                    } else if req.contains("createqsbaddress") {
                        r#"{"result":{"address":"qst1newtestaddr","status":"ready"},"error":null}"#
                            .to_string()
                    } else if req.contains("fundqsbaddress") {
                        format!(
                            r#"{{"result":{{"txid":"{}","vout":0,"status":"success"}},"error":null}}"#,
                            txid_c
                        )
                    } else if req.contains("exportqsbgrind") {
                        format!(
                            r#"{{"result":{{"funding_txid":"{}","funding_vout":0,"dest_address":"tb1qantony","pin_sig":"3006","sig_r1":"3006","sig_r2":"3006","txin0_preimage_hex":"0102","contains_preimages":false}},"error":null}}"#,
                            txid_c
                        )
                    } else if req.contains("createqsbspend") {
                        r#"{"result":{"rawtx":"02000000deadbeef","status":"success"},"error":null}"#
                            .to_string()
                    } else {
                        r#"{"result":null,"error":"unknown"}"#.to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.qsb_rpc_addr = Some(mock_rpc);
        cfg.qsb_rpc_wallet = Some("qsb_signet".to_string());
        cfg.qsb_rpc_user = Some("rpcu".to_string());
        cfg.qsb_rpc_pass = Some("rpcp".to_string());
        let mut srv = spawn_desktop_server(cfg).unwrap();

        let (st, s_body) =
            http_forward(srv.listen_addr, "GET", "/api/v1/qsb/status", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(s_body.contains("\"ready\":3"));

        let (st, c_body) =
            http_forward(srv.listen_addr, "POST", "/api/v1/qsb/create", &[], Some("{}")).unwrap();
        assert_eq!(st, 200);
        assert!(c_body.contains("qst1newtestaddr"));

        // Fund without confirm=true rejected
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/fund",
            &[],
            Some(r#"{"qsb_id":"qst1newtestaddr","amount_btc":0.001}"#),
        )
        .unwrap();
        assert_eq!(st, 400);

        // Fund below dust floor rejected
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/fund",
            &[],
            Some(r#"{"qsb_id":"qst1newtestaddr","amount_btc":0.0001,"confirm":true}"#),
        )
        .unwrap();
        assert_eq!(st, 400);

        // Valid fund passes
        let (st, f_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/fund",
            &[],
            Some(r#"{"qsb_id":"qst1newtestaddr","amount_btc":0.001,"confirm":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(f_body.contains(&txid));

        // Direct L1 QSB export-grind or spend to shielded msc1... MUST be blocked with bridge guidance
        let shielded_dest_exp = format!(
            r#"{{"txid":"{}","vout":0,"destination":"msc1qypzyg3zyg3zyg3zyg3zyg3","provider":"runpod"}}"#,
            txid
        );
        let (st, sh_exp_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/export-grind",
            &[],
            Some(&shielded_dest_exp),
        )
        .unwrap();
        assert_eq!(st, 400);
        assert!(sh_exp_body.contains("\"requires_shielded_bridge\":true"), "got: {sh_exp_body}");

        let shielded_dest_spend = format!(
            r#"{{"txid":"{}","vout":0,"destination":"msc1qypzyg3zyg3zyg3zyg3zyg3","locktime":500,"round1_indices":[0,1,2,3,4,5,6,7,8],"round2_indices":[10,11,12,13,14,15,16,17,18]}}"#,
            txid
        );
        let (st, sh_sp_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/spend",
            &[],
            Some(&shielded_dest_spend),
        )
        .unwrap();
        assert_eq!(st, 400);
        assert!(sh_sp_body.contains("\"requires_shielded_bridge\":true"), "got: {sh_sp_body}");

        // Export grind runs zero-secret audit
        let exp_req = format!(
            r#"{{"txid":"{}","vout":0,"destination":"tb1qantony","provider":"runpod"}}"#,
            txid
        );
        let (st, e_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/export-grind",
            &[],
            Some(&exp_req),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(e_body.contains("\"safe_public_only\":true"));
        assert!(e_body.contains("RunPod"));

        // Spend rejects invalid HORS indices and accepts 9 distinct [0..149]
        let bad_spend = format!(
            r#"{{"txid":"{}","vout":0,"destination":"tb1qantony","locktime":500,"round1_indices":"[0,0,1]","round2_indices":"[0,1,2,3,4,5,6,7,8]"}}"#,
            txid
        );
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/spend",
            &[],
            Some(&bad_spend),
        )
        .unwrap();
        assert_eq!(st, 400);

        let ok_spend = format!(
            r#"{{"txid":"{}","vout":0,"destination":"tb1qantony","locktime":500,"round1_indices":[0,1,2,3,4,5,6,7,8],"round2_indices":[10,11,12,13,14,15,16,17,18]}}"#,
            txid
        );
        let (st, sp_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/spend",
            &[],
            Some(&ok_spend),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(sp_body.contains("02000000deadbeef"));
        // Credentials never leaked to browser
        assert!(!sp_body.contains("rpcp"));

        srv.stop();
    }

    #[test]
    fn desktop_wot_multi_mirror_sync_anti_censorship_and_restart_persistence() {
        use mastercoin_escrow::privacy::fill_os_random;
        use mastercoin_escrow::{WotArtifact, WotMirrorServer};
        use mastercoin_tx::crypto::SecretKey;
        use mastercoin_wire::hash::sha256;

        fn sk(seed: u8) -> SecretKey {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        }

        // 1. DesktopConfig::validate enforces RFC 7686 .onion fail-closed
        let mut bad_onion = DesktopConfig::default();
        bad_onion.wot_mirrors = vec!["revocation.onion:80".to_string()];
        assert!(bad_onion.validate().is_err());

        let mut ok_onion = DesktopConfig::default();
        ok_onion.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());
        ok_onion.wot_mirrors = vec!["revocation.onion:80".to_string()];
        assert!(ok_onion.validate().is_ok());

        let mut colliding = DesktopConfig::default();
        colliding.wot_store_path = Some(PathBuf::from("/tmp/same.json"));
        colliding.wot_cursors_path = Some(PathBuf::from("/tmp/same.json"));
        assert!(colliding.validate().is_err());

        // 2. Spin up 2 live loopback WOT mirrors
        let m1 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m2 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let m1_addr = m1.local_addr().to_string();
        let m2_addr = m2.local_addr().to_string();

        let seed_sk = sk(51);
        let seller_sk = sk(52);
        let seed_pk_hex = hex::encode(&seed_sk.compressed_pubkey());
        let seller_pk_hex = hex::encode(&seller_sk.compressed_pubkey());

        let card = WotArtifact::Card(
            IdentityCard::create_signed(
                &seller_sk,
                WotRole::Seller,
                "Desktop Mirror Shop".to_string(),
                Some("desktopshop.onion:80".to_string()),
                None,
                0,
                None,
                1_750_000_000,
            )
            .unwrap(),
        );
        let vouch = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 100 },
                1_750_000_010,
                [0u8; 32],
            )
            .unwrap(),
        );
        let c1 = WotMirrorClient::new(&m1_addr, None).unwrap();
        c1.submit_artifact(&card).unwrap();
        c1.submit_artifact(&vouch).unwrap();

        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let tag = hex::encode(&rnd);
        let store_path = std::env::temp_dir().join(format!("mc_desk_wot_{}.json", tag));
        let cursors_path = std::env::temp_dir().join(format!("mc_desk_cur_{}.json", tag));
        let mock: SocketAddr = "127.0.0.1:1".parse().unwrap();

        let cfg1 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            shielded_addr: mock,
            sponsor_addr: mock,
            wot_store_path: Some(store_path.clone()),
            wot_cursors_path: Some(cursors_path.clone()),
            wot_mirrors: vec![m1_addr.clone(), m2_addr.clone(), m1_addr.clone()],
            ..DesktopConfig::default()
        };
        let mut srv1 = spawn_desktop_server(cfg1).unwrap();

        // Embedded UI includes mirror sync controls & health reports deduplicated mirror count
        let (st, html) = http_forward(srv1.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("btn-wot-mirror-sync"));
        assert!(html.contains("btn-wot-mirrors"));

        let (st, health) =
            http_forward(srv1.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"wot_mirrors\":{\"configured\":2"), "health: {}", health);

        // GET /api/v1/commerce/wot/mirrors lists both mirrors at cursor 0
        let (st, mir_before) = http_forward(
            srv1.listen_addr,
            "GET",
            "/api/v1/commerce/wot/mirrors",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(mir_before.contains("\"mirrors_count\":2"), "got: {}", mir_before);
        assert!(mir_before.contains("\"cursors_persisted\":true"), "got: {}", mir_before);

        // Add trusted seed
        let seed_body = format!(r#"{{"pubkey":"{}","weight":100}}"#, seed_pk_hex);
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&seed_body),
        )
        .unwrap();
        assert_eq!(st, 200);

        // Sync across both mirrors (min_mirrors = 2) -> seller becomes TRUSTED
        let (st, sync1) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/mirror-sync",
            &[],
            Some(r#"{"min_mirrors":2}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "sync1: {}", sync1);
        assert!(sync1.contains("\"healthy_mirrors\":2"), "sync1: {}", sync1);
        assert!(sync1.contains("\"total_accepted\":2"), "sync1: {}", sync1);

        let eval_body = format!(r#"{{"pubkey":"{}","role":"seller"}}"#, seller_pk_hex);
        let (st, ev1) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&eval_body),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ev1.contains("\"verdict\":\"TRUSTED\""), "ev1: {}", ev1);

        // Anti-censorship: m1 censors emergency revocation, ONLY m2 receives it!
        let revoke = WotArtifact::Attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"desktop-revoked"),
                },
                1_750_000_050,
                [0u8; 32],
            )
            .unwrap(),
        );
        WotMirrorClient::new(&m2_addr, None)
            .unwrap()
            .submit_artifact(&revoke)
            .unwrap();

        let (st, sync2) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/mirror-sync",
            &[],
            Some(r#"{"min_mirrors":2}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "sync2: {}", sync2);
        assert!(sync2.contains("\"total_fetched\":1"), "sync2: {}", sync2);

        let (st, ev2) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&eval_body),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ev2.contains("\"verdict\":\"REVOKED\""), "ev2: {}", ev2);

        // Negative security checks: SSRF field injection, invalid min_mirrors, "0x" pubkey
        for bad_sync in [
            r#"{"mirrors":["127.0.0.1:9999"]}"#,
            r#"{"min_mirrors":0}"#,
            r#"{"min_mirrors":3}"#,
            r#"{"min_mirrors":"bad"}"#,
        ] {
            let (st, _) = http_forward(
                srv1.listen_addr,
                "POST",
                "/api/v1/commerce/wot/mirror-sync",
                &[],
                Some(bad_sync),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {}", bad_sync);
        }
        let bad_0x_seed = format!(r#"{{"pubkey":"0x{}","weight":100}}"#, "aa".repeat(32));
        let (st, _) = http_forward(
            srv1.listen_addr,
            "POST",
            "/api/v1/commerce/wot/seed",
            &[],
            Some(&bad_0x_seed),
        )
        .unwrap();
        assert_eq!(st, 400);

        srv1.stop();

        // 3. Restart desktop server on same store + cursors -> REVOKED and persisted cursors survive!
        let cfg2 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            shielded_addr: mock,
            sponsor_addr: mock,
            wot_store_path: Some(store_path.clone()),
            wot_cursors_path: Some(cursors_path.clone()),
            wot_mirrors: vec![m1_addr.clone(), m2_addr.clone()],
            ..DesktopConfig::default()
        };
        let mut srv2 = spawn_desktop_server(cfg2).unwrap();
        let (st, ev_restarted) = http_forward(
            srv2.listen_addr,
            "POST",
            "/api/v1/commerce/wot/evaluate",
            &[],
            Some(&eval_body),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(ev_restarted.contains("\"verdict\":\"REVOKED\""), "ev_restarted: {}", ev_restarted);

        let (st, mir_after) = http_forward(
            srv2.listen_addr,
            "GET",
            "/api/v1/commerce/wot/mirrors",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(
            mir_after.contains(&format!("{{\"mirror\":\"{}\",\"since\":2}}", m1_addr)),
            "mir_after: {}",
            mir_after
        );
        assert!(
            mir_after.contains(&format!("{{\"mirror\":\"{}\",\"since\":1}}", m2_addr)),
            "mir_after: {}",
            mir_after
        );
        srv2.stop();

        // 4. Server with no mirrors configured returns 400 on /mirror-sync
        let cfg3 = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock,
            shielded_addr: mock,
            sponsor_addr: mock,
            ..DesktopConfig::default()
        };
        let mut srv3 = spawn_desktop_server(cfg3).unwrap();
        let (st, _) = http_forward(
            srv3.listen_addr,
            "POST",
            "/api/v1/commerce/wot/mirror-sync",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 400);
        srv3.stop();

        m1.shutdown();
        m2.shutdown();
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(&cursors_path);
    }

    #[test]
    fn validate_subaddress_body_accepts_valid_and_rejects_malformed() {
        assert_eq!(validate_subaddress_body("").unwrap(), r#"{"account":0}"#);
        assert_eq!(validate_subaddress_body("{}").unwrap(), r#"{"account":0}"#);
        assert_eq!(
            validate_subaddress_body(r#"{"account":2}"#).unwrap(),
            r#"{"account":2}"#
        );
        assert_eq!(
            validate_subaddress_body(r#"{"account":1,"index":7}"#).unwrap(),
            r#"{"account":1,"index":7}"#
        );
        assert_eq!(
            validate_subaddress_body(r#"{"index":0}"#).unwrap(),
            r#"{"account":0,"index":0}"#
        );

        for bad in [
            r#"{"bogus":1}"#,
            r#"{"account":4294967296}"#,
            r#"{"index":4294967296}"#,
            r#"{"account":-1}"#,
            r#"{"account":"0"}"#,
            r#"{"account":0,"account":1}"#,
            r#"{"index":1,"index":2}"#,
            r#"[]"#,
        ] {
            assert!(
                validate_subaddress_body(bad).is_err(),
                "expected error for {}",
                bad
            );
        }
    }

    #[test]
    fn desktop_shielded_subaddress_proxy_live_bridge() {
        use std::io::Write;
        use std::net::TcpListener;

        let mock_wallet = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_wallet.local_addr().unwrap();
        let expected_token = "ab".repeat(32);
        let tok_bg = expected_token.clone();

        let wallet_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = mock_wallet.accept().unwrap();
                let req = read_mock_http_request(&mut s);
                let auth_ok = req.contains(&format!("Authorization: Bearer {}", tok_bg));
                let body = if !auth_ok {
                    r#"{"error":"unauthorized"}"#.to_string()
                } else if req.starts_with("POST /wallet/subaddress ") {
                    assert!(req.contains(r#"{"account":3,"index":4}"#), "req: {req}");
                    r#"{"ok":true,"version":2,"account":3,"index":4,"address":"msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}"#.to_string()
                } else if req.starts_with("GET /wallet/subaddresses ") {
                    r#"{"ok":true,"registered_lookahead":200,"issued_subaddresses":[{"account":3,"index":4,"address":"msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}],"account_balances":{"3":{"1":250}},"total_balances":{"1":250}}"#.to_string()
                } else {
                    r#"{"error":"unexpected route"}"#.to_string()
                };
                let status = if auth_ok { "200 OK" } else { "401 Unauthorized" };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            proxy_addr: mock_addr,
            shielded_addr: mock_addr,
            shielded_token_hex: Some(expected_token),
            sponsor_addr: mock_addr,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Valid POST /api/v1/shielded/subaddress forwards normalized JSON + server-side Bearer token
        let (st, created) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/subaddress",
            &[],
            Some(r#"{"account":3,"index":4}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "created: {}", created);
        assert!(created.contains(r#""version":2"#), "created: {}", created);
        assert!(created.contains(r#""account":3,"index":4"#), "created: {}", created);

        // 2. Valid GET /api/v1/shielded/subaddresses forwards server-side Bearer token
        let (st, listed) = http_forward(
            srv.listen_addr,
            "GET",
            "/api/v1/shielded/subaddresses",
            &[],
            None,
        )
        .unwrap();
        assert_eq!(st, 200, "listed: {}", listed);
        assert!(listed.contains(r#""registered_lookahead":200"#), "listed: {}", listed);
        assert!(listed.contains(r#""account_balances":{"3":{"1":250}}"#), "listed: {}", listed);

        // 3. Invalid POST /api/v1/shielded/subaddress rejected locally with 400 before hitting wallet
        let (st_bad, err_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/subaddress",
            &[],
            Some(r#"{"account":4294967296}"#),
        )
        .unwrap();
        assert_eq!(st_bad, 400, "err_body: {}", err_body);

        // 4. HTML and JS include the new subaddress UI controls without innerHTML
        let (st_html, html) = http_forward(srv.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st_html, 200);
        assert!(html.contains("btn-sh-new-subaddr"));
        assert!(html.contains("btn-sh-list-subaddrs"));

        let (st_js, js) = http_forward(srv.listen_addr, "GET", "/app.js", &[], None).unwrap();
        assert_eq!(st_js, 200);
        assert!(js.contains("/api/v1/shielded/subaddress"));
        assert!(js.contains("/api/v1/shielded/subaddresses"));
        assert!(!js.contains("innerHTML"), "app.js must never use innerHTML");

        srv.stop();
        wallet_thread.join().unwrap();
    }

    #[test]
    fn wallet_backup_recovery_and_qsb_backup_guards() {
        let sh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sh_addr = sh_listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..5 {
                if let Ok((mut s, _)) = sh_listener.accept() {
                    let req = read_mock_http_request(&mut s);
                    let body = if req.starts_with("GET /wallet/status") {
                        r#"{"persistent":false,"wallet_file":"","pool_addr":"127.0.0.1:18700","address":"msc1qtest","seed_fingerprint":"0123456789abcdef","owned_note_count":0}"#.to_string()
                    } else if req.starts_with("POST /wallet/backup") {
                        assert!(req.contains("\"confirm\":true"));
                        r#"{"ok":true,"format":"MCW1","filename":"mastercoin-shielded-0123456789abcdef.mcw","mcw_base64":"TUNXMWR1bW15","bytes":9,"sha256":"aaaa","seed_fingerprint":"0123456789abcdef","persistent":false}"#.to_string()
                    } else if req.starts_with("POST /wallet/export-seed") {
                        assert!(req.contains("\"confirm_reveal_secret\":true"));
                        r#"{"ok":true,"recovery_code":"mscseed1qqqq","seed_hex":"00","seed_fingerprint":"0123456789abcdef","persistent":false}"#.to_string()
                    } else if req.starts_with("POST /wallet/restore") {
                        assert!(req.contains("\"confirm_overwrite\":true"));
                        r#"{"ok":true,"address":"msc1qrestored","seed_fingerprint":"fedcba9876543210","persistent":false,"persisted_to_disk":false}"#.to_string()
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let qsb_backup_path = std::env::temp_dir()
            .join("qsb-backup.dat")
            .to_string_lossy()
            .into_owned();
        let qsb_backup_json = crate::ux::escape_json(&qsb_backup_path);
        let qsb_expected = qsb_backup_json.clone();

        let qsb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let qsb_addr = qsb_listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = qsb_listener.accept() {
                let req = read_mock_http_request(&mut s);
                assert!(req.contains("backupwallet"));
                assert!(req.contains(&qsb_expected), "expected {qsb_expected} in {req}");
                let body = r#"{"result":null,"error":null}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.shielded_addr = sh_addr;
        cfg.shielded_token_hex = Some("bb".repeat(32));
        cfg.qsb_rpc_addr = Some(qsb_addr);
        cfg.qsb_rpc_wallet = Some("qsb_signet".to_string());
        cfg.qsb_rpc_user = Some("u".to_string());
        cfg.qsb_rpc_pass = Some("p".to_string());
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Shielded status
        let (st, s_body) =
            http_forward(srv.listen_addr, "GET", "/api/v1/shielded/status", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(s_body.contains("\"persistent\":false"));

        // 2. Shielded backup guards (no confirm / short passphrase rejected) + happy path
        for bad in [
            r#"{"passphrase":"longenoughpass"}"#,
            r#"{"passphrase":"short","confirm":true}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/shielded/backup",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }
        let (st, b_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/backup",
            &[],
            Some(r#"{"passphrase":"longenoughpass","confirm":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(b_body.contains("\"format\":\"MCW1\""));

        // 3. Shielded export-seed guard + happy path
        let (st, _) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/export-seed",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 400);
        let (st, e_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/export-seed",
            &[],
            Some(r#"{"confirm_reveal_secret":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(e_body.contains("mscseed1"));

        // 4. Shielded restore guards + happy paths (.mcw and recovery_code)
        for bad in [
            r#"{"recovery_code":"mscseed1qqqq"}"#,
            r#"{"mcw_base64":"TUNXMWR1bW15","confirm_overwrite":true}"#,
            r#"{"mcw_base64":"TUNXMWR1bW15","recovery_code":"mscseed1qqqq","passphrase":"p","confirm_overwrite":true}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/shielded/restore",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }
        let (st, r1) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/restore",
            &[],
            Some(r#"{"mcw_base64":"TUNXMWR1bW15","passphrase":"longenoughpass","confirm_overwrite":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(r1.contains("msc1qrestored"));
        let (st, r2) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/shielded/restore",
            &[],
            Some(r#"{"recovery_code":"mscseed1qqqq","confirm_overwrite":true}"#),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(r2.contains("msc1qrestored"));

        // 5. QSB backupwallet guards (no confirm / relative / traversal rejected) + happy path
        for bad in [
            r#"{"destination":"/tmp/qsb-backup.dat"}"#,
            r#"{"destination":"relative.dat","confirm":true}"#,
            r#"{"destination":"/tmp/../etc/passwd","confirm":true}"#,
        ] {
            let (st, _) = http_forward(
                srv.listen_addr,
                "POST",
                "/api/v1/qsb/backup",
                &[],
                Some(bad),
            )
            .unwrap();
            assert_eq!(st, 400, "expected 400 for {bad}");
        }
        let happy_qsb_req = format!(
            r#"{{"destination":"{}","confirm":true}}"#,
            qsb_backup_json
        );
        let (st, q_body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/qsb/backup",
            &[],
            Some(&happy_qsb_req),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(q_body.contains("\"ok\":true"));

        srv.stop();
    }

    #[test]
    fn test_desktop_network_scoped_shielded_address_validation() {
        let main_addr = "msc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";
        let signet_addr = "tmsc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";
        let regtest_addr = "rmsc1qypzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3";

        assert!(is_shielded_unified_addr(main_addr));
        assert!(is_shielded_unified_addr(signet_addr));
        assert!(is_shielded_unified_addr(regtest_addr));
        assert!(is_shielded_unified_addr(
            "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu"
        ));
        assert!(!is_shielded_unified_addr("msc1:legacy"));
        assert!(normalize_shielded_send_body_for_network(
            r#"{"address":"msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6","asset_id":1,"amount":100}"#,
            "mainnet"
        )
        .unwrap_err()
        .contains("StarkPrivate"));

        // Matching network passes
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{main_addr}","asset_id":1,"amount":100}}"#),
            "mainnet"
        )
        .is_ok());
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{signet_addr}","asset_id":1,"amount":100}}"#),
            "signet"
        )
        .is_ok());
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{signet_addr}","asset_id":1,"amount":100}}"#),
            "testnet"
        )
        .is_ok());
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{regtest_addr}","asset_id":1,"amount":100}}"#),
            "regtest"
        )
        .is_ok());

        // Cross-network MUST be rejected
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{main_addr}","asset_id":1,"amount":100}}"#),
            "signet"
        )
        .unwrap_err()
        .contains("network mismatch"));
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{signet_addr}","asset_id":1,"amount":100}}"#),
            "mainnet"
        )
        .unwrap_err()
        .contains("network mismatch"));
        assert!(normalize_shielded_send_body_for_network(
            &format!(r#"{{"address":"{regtest_addr}","asset_id":1,"amount":100}}"#),
            "signet"
        )
        .unwrap_err()
        .contains("network mismatch"));
    }

    #[test]
    fn test_wallet_setup_and_validation_guards() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "mc-desk-wallet-setup-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let wallet_path = tmp_dir.join("signet-shielded.mcw");

        let mut cfg = DesktopConfig::default();
        cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
        cfg.shielded_addr = "127.0.0.1:1".parse().unwrap();
        cfg.network = "signet".to_string();
        cfg.shielded_wallet_file = Some(wallet_path.clone());
        let mut srv = spawn_desktop_server(cfg).unwrap();

        // 1. Setup status reports needs_setup when no wallet file exists
        let (st, setup) =
            http_forward(srv.listen_addr, "GET", "/api/v1/wallet/setup", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(setup.contains("\"state\":\"needs_setup\""), "{}", setup);
        assert!(setup.contains("\"network\":\"signet\""), "{}", setup);
        assert!(setup.contains("\"wallet_file_exists\":false"), "{}", setup);

        // 2. Health includes active network for UI default syncing
        let (st, health) =
            http_forward(srv.listen_addr, "GET", "/api/v1/health", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(health.contains("\"network\":\"signet\""), "{}", health);

        // 3. Create rejects short passphrase (< 8 chars)
        let (st, body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/wallet/create",
            &[],
            Some(r#"{"passphrase":"short"}"#),
        )
        .unwrap();
        assert_eq!(st, 400);
        assert!(body.contains("at least 8"), "{}", body);

        // 4. Unlock fails with 404 when no saved wallet file exists
        let (st, body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/wallet/unlock",
            &[],
            Some(r#"{"passphrase":"some-valid-passphrase"}"#),
        )
        .unwrap();
        assert_eq!(st, 404);
        assert!(body.contains("No saved wallet"), "{}", body);

        // 5. Import rejects missing source and enforces overwrite protection
        let (st, body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/wallet/import",
            &[],
            Some(r#"{"passphrase":"strong-local-pass"}"#),
        )
        .unwrap();
        assert_eq!(st, 400);
        assert!(body.contains("recovery code"), "{}", body);

        // 6. Existing wallet file switches state to locked & blocks unconfirmed create overwrite
        std::fs::write(&wallet_path, b"dummy-mcw").unwrap();
        let (st, setup2) =
            http_forward(srv.listen_addr, "GET", "/api/v1/wallet/setup", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(setup2.contains("\"state\":\"locked\""), "{}", setup2);
        assert!(setup2.contains("\"wallet_file_exists\":true"), "{}", setup2);

        let (st, body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/wallet/create",
            &[],
            Some(r#"{"passphrase":"strong-local-pass"}"#),
        )
        .unwrap();
        assert_eq!(st, 409);
        assert!(body.contains("already exists"), "{}", body);

        // 7. Lock is idempotent when already locked
        let (st, body) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/wallet/lock",
            &[],
            Some("{}"),
        )
        .unwrap();
        assert_eq!(st, 200);
        assert!(body.contains("\"state\":\"locked\""), "{}", body);

        // 8. UI HTML embeds onboarding + backup modal + sticky receive box + hardware view
        let (st, html) = http_forward(srv.listen_addr, "GET", "/", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(html.contains("wallet-onboarding-card"));
        assert!(html.contains("backup-modal"));
        assert!(html.contains("receive-addr-box"));
        assert!(html.contains("btn-enable-tor"));
        assert!(html.contains("view-hardware"));

        // 9. Hardware Wallet & PSBT API endpoints
        let (st, hw_devs) =
            http_forward(srv.listen_addr, "GET", "/api/v1/hw/devices", &[], None).unwrap();
        assert_eq!(st, 200);
        assert!(hw_devs.contains("\"trezor\""), "{}", hw_devs);
        assert!(hw_devs.contains("\"ledger\""), "{}", hw_devs);

        let psbt_req = format!(
            r#"{{"input_txid":"{}","input_vout":0,"input_value_sats":100000,"input_address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","recipient_address":"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7","change_address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","property_id":1,"amount_atomic":100000000,"fee_sats":1000}}"#,
            "11".repeat(32)
        );
        let (st, built) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/hw/psbt/build",
            &[],
            Some(&psbt_req),
        )
        .unwrap();
        assert_eq!(st, 200, "{}", built);
        assert!(built.contains("\"recipient_vout\":2"), "{}", built);
        let psbt_b64 = extract_json_str(&built, "psbt_base64").unwrap();
        let (st, insp) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/hw/psbt/inspect",
            &[],
            Some(&format!(r#"{{"psbt":"{}"}}"#, psbt_b64)),
        )
        .unwrap();
        assert_eq!(st, 200, "{}", insp);
        assert!(insp.contains("\"omni_property_id\":1"), "{}", insp);
        assert!(insp.contains("\"is_fully_signed\":false"), "{}", insp);

        // Watch-only rejects xprv and accepts public descriptor
        let (st, bad_wo) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/hw/watch-only",
            &[],
            Some(r#"{"label":"Bad","signer_kind":"ledger","descriptor":"wpkh(xprv1234)"}"#),
        )
        .unwrap();
        assert_eq!(st, 400, "{}", bad_wo);
        let (st, ok_wo) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/hw/watch-only",
            &[],
            Some(r#"{"label":"Ledger Flex","signer_kind":"ledger","fingerprint":"a1b2c3d4","descriptor":"wpkh([a1b2c3d4/84h/1h/0h]tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)"}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "{}", ok_wo);
        assert!(ok_wo.contains("Ledger Flex"), "{}", ok_wo);

        // Universal Payment URI build & parse roundtrip + security guards
        let (st, built_uri) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/uri/build",
            &[],
            Some(r#"{"recipient":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","asset_id":31,"amount_atomic":100000000,"rails":"btc,xmr,arb-usdt","clearinghouse":"mastercoin7777777.onion:18800","label":"Signet Shop"}"#),
        )
        .unwrap();
        assert_eq!(st, 200, "{}", built_uri);
        let uri_val = extract_json_str(&built_uri, "uri").unwrap();
        let (st, parsed_uri) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/uri/parse",
            &[],
            Some(&format!(
                r#"{{"uri":"{}","require_tor_clearing":true}}"#,
                crate::ux::escape_json(&uri_val)
            )),
        )
        .unwrap();
        assert_eq!(st, 200, "{}", parsed_uri);
        assert!(parsed_uri.contains("\"clearing_is_onion\":true"), "{}", parsed_uri);

        // Cross-network mainnet URI rejected on signet desktop
        let (st, bad_net) = http_forward(
            srv.listen_addr,
            "POST",
            "/api/v1/uri/parse",
            &[],
            Some(r#"{"uri":"mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?asset=1&amount=100"}"#),
        )
        .unwrap();
        assert_eq!(st, 400, "{}", bad_net);

        srv.stop();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn desktop_platform_and_pending_uri_lifecycle() {
        // Validation rejects unsafe or non-payment launch URIs
        assert!(validate_launch_uri("").is_err());
        assert!(validate_launch_uri("javascript:alert(1)").is_err());
        assert!(validate_launch_uri("https://example.com").is_err());
        assert!(validate_launch_uri("mastercoin:bc1qtest\r\nInjected: 1").is_err());
        assert!(validate_launch_uri(&format!("mastercoin:{}", "a".repeat(2050))).is_err());
        assert!(validate_launch_uri("mastercoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?asset=1&amount=100").is_ok());
        assert!(validate_launch_uri("bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").is_ok());

        let launch_uri = "mastercoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?asset=31&amount=250000000";
        let cfg = DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            initial_uri: Some(launch_uri.to_string()),
            app_window_mode: true,
            ..DesktopConfig::default()
        };
        let mut srv = spawn_desktop_server(cfg).expect("spawn desktop with initial_uri");
        let auth = [("X-Mastercoin-Session", srv.session_token.as_str())];

        // Unauthenticated requests must be rejected with 401 (use super::http_forward to bypass test auto-auth)
        let (st_unauth_p, _) =
            super::http_forward(srv.listen_addr, "GET", "/api/v1/platform", &[], None).unwrap();
        assert_eq!(st_unauth_p, 401);
        let (st_unauth_u, _) =
            super::http_forward(srv.listen_addr, "GET", "/api/v1/ui/pending-uri", &[], None)
                .unwrap();
        assert_eq!(st_unauth_u, 401);

        // Authenticated /api/v1/platform reports OS, app_window_mode, and has_pending_uri=true
        let (st, plat) = http_forward(srv.listen_addr, "GET", "/api/v1/platform", &auth, None).unwrap();
        assert_eq!(st, 200, "{}", plat);
        assert!(plat.contains("\"app_window_mode\":true"), "{}", plat);
        assert!(plat.contains("\"uri_scheme_supported\":true"), "{}", plat);
        assert!(plat.contains("\"has_pending_uri\":true"), "{}", plat);

        // First GET /api/v1/ui/pending-uri returns and consumes the URI
        let (st, first) = http_forward(srv.listen_addr, "GET", "/api/v1/ui/pending-uri", &auth, None).unwrap();
        assert_eq!(st, 200, "{}", first);
        assert_eq!(extract_json_str(&first, "uri").as_deref(), Some(launch_uri));

        // Second GET returns null (one-shot consumption) and platform flips has_pending_uri=false
        let (st, second) = http_forward(srv.listen_addr, "GET", "/api/v1/ui/pending-uri", &auth, None).unwrap();
        assert_eq!(st, 200, "{}", second);
        assert!(second.contains("\"uri\":null"), "{}", second);

        let (st, plat2) = http_forward(srv.listen_addr, "GET", "/api/v1/platform", &auth, None).unwrap();
        assert_eq!(st, 200, "{}", plat2);
        assert!(plat2.contains("\"has_pending_uri\":false"), "{}", plat2);

        srv.stop();
    }
}

