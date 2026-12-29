//! Loopback-only local daemon discovery, auto-token generation, and process supervision
//! for `mastercoin-desktop --managed`.

use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mastercoin_escrow::privacy::fill_os_random;

use crate::{is_loopback_addr, normalize_desktop_network, DesktopConfig};

/// Default loopback SOCKS5 port used when `mastercoin-desktop` auto-starts a managed Tor daemon.
pub const MANAGED_TOR_SOCKS_ADDR: &str = "127.0.0.1:9055";

/// Returns the user's home directory from `HOME` (Unix) or `USERPROFILE` (Windows).
pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Returns the default per-network encrypted shielded wallet path:
/// `~/.mastercoin/wallets/<network>-shielded.mcw`.
pub fn default_wallet_file_path(network: &str) -> Result<PathBuf, String> {
    let norm = normalize_desktop_network(network)?;
    let home = user_home_dir()
        .ok_or_else(|| "cannot determine home directory (HOME/USERPROFILE unset)".to_string())?;
    Ok(home
        .join(".mastercoin")
        .join("wallets")
        .join(format!("{}-shielded.mcw", norm)))
}

/// Returns the default local Tor data directory (`~/.mastercoin/tor-data`).
pub fn default_tor_data_dir() -> Result<PathBuf, String> {
    let home = user_home_dir()
        .ok_or_else(|| "cannot determine home directory (HOME/USERPROFILE unset)".to_string())?;
    Ok(home.join(".mastercoin").join("tor-data"))
}

/// Ensures a private directory exists (mode `0700` on Unix).
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create directory {}: {}", dir.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Probes common local loopback Tor SOCKS5 ports (`9050` Tor daemon, `9150` Tor Browser, `9055` managed Tor).
pub fn detect_local_tor_socks5() -> Option<(SocketAddr, &'static str)> {
    let candidates: &[(&str, &str)] = &[
        ("127.0.0.1:9050", "Tor Daemon"),
        ("127.0.0.1:9150", "Tor Browser"),
        (MANAGED_TOR_SOCKS_ADDR, "Managed Tor"),
    ];
    for &(addr_str, label) in candidates {
        if let Ok(addr) = addr_str.parse::<SocketAddr>() {
            if tcp_reachable(addr) {
                return Some((addr, label));
            }
        }
    }
    None
}

/// Locates a local `tor` binary (`PATH`, Homebrew on macOS, or bundled inside Tor Browser.app).
pub fn find_tor_binary() -> Option<(PathBuf, &'static str)> {
    #[cfg(windows)]
    let bin_name = "tor.exe";
    #[cfg(not(windows))]
    let bin_name = "tor";

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some((candidate, "System Tor"));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        for &(p, label) in &[
            ("/opt/homebrew/bin/tor", "Homebrew Tor"),
            ("/usr/local/bin/tor", "Homebrew Tor"),
            (
                "/Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
                "Tor Browser",
            ),
        ] {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some((path, label));
            }
        }
        if let Some(home) = user_home_dir() {
            let user_tb = home
                .join("Applications")
                .join("Tor Browser.app")
                .join("Contents")
                .join("MacOS")
                .join("Tor")
                .join("tor");
            if user_tb.is_file() {
                return Some((user_tb, "Tor Browser"));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        for &(p, label) in &[
            ("/usr/bin/tor", "System Tor"),
            ("/usr/local/bin/tor", "System Tor"),
        ] {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some((path, label));
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(home) = user_home_dir() {
            for rel in [
                "Desktop\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe",
                "AppData\\Local\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe",
            ] {
                let p = home.join(rel);
                if p.is_file() {
                    return Some((p, "Tor Browser"));
                }
            }
        }
        for abs in [
            "C:\\Program Files\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe",
            "C:\\Program Files (x86)\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe",
        ] {
            let p = PathBuf::from(abs);
            if p.is_file() {
                return Some((p, "Tor Browser"));
            }
        }
    }

    None
}

/// Supervises a loopback-only Tor SOCKS5 process started automatically by `mastercoin-desktop`.
pub struct ManagedTor {
    pub socks_addr: SocketAddr,
    pub source_label: String,
    child: Option<Child>,
}

impl ManagedTor {
    /// Detects an already-running local Tor SOCKS5 proxy or starts a managed loopback Tor daemon
    /// bound to `127.0.0.1:9055`. Returns `Ok(Some(ManagedTor))` when Tor is ready, or `Ok(None)`
    /// if no Tor binary is installed on this machine.
    pub fn start_or_detect(cfg: &mut DesktopConfig) -> Result<Option<Self>, String> {
        if let Some(explicit) = cfg.socks5_proxy {
            return Ok(Some(Self {
                socks_addr: explicit,
                source_label: "Configured SOCKS5".to_string(),
                child: None,
            }));
        }
        if let Some((addr, label)) = detect_local_tor_socks5() {
            cfg.socks5_proxy = Some(addr);
            return Ok(Some(Self {
                socks_addr: addr,
                source_label: label.to_string(),
                child: None,
            }));
        }
        let Some((tor_bin, label)) = find_tor_binary() else {
            return Ok(None);
        };
        let socks_addr: SocketAddr = MANAGED_TOR_SOCKS_ADDR
            .parse()
            .map_err(|e| format!("invalid managed tor addr: {}", e))?;
        let data_dir = default_tor_data_dir()?;
        ensure_private_dir(&data_dir)?;

        let mut cmd = Command::new(&tor_bin);
        cmd.args([
            "--SocksPort",
            MANAGED_TOR_SOCKS_ADDR,
            "--DataDirectory",
            &data_dir.to_string_lossy(),
            "--ClientOnly",
            "1",
            "--Log",
            "err stderr",
        ]);
        #[cfg(target_os = "macos")]
        if let Some(parent) = tor_bin.parent() {
            cmd.env("DYLD_LIBRARY_PATH", parent);
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to launch {}: {}", tor_bin.display(), e))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if tcp_reachable(socks_addr) {
                cfg.socks5_proxy = Some(socks_addr);
                return Ok(Some(Self {
                    socks_addr,
                    source_label: format!("Auto-started ({})", label),
                    child: Some(child),
                }));
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!(
                    "managed tor exited early with status {}",
                    status
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // Tor may still be binding; keep it running only if alive and reachable, else clean up.
        if tcp_reachable(socks_addr) {
            cfg.socks5_proxy = Some(socks_addr);
            Ok(Some(Self {
                socks_addr,
                source_label: format!("Auto-started ({})", label),
                child: Some(child),
            }))
        } else {
            let _ = child.kill();
            let _ = child.wait();
            Err("managed tor did not open loopback SOCKS5 port in time".to_string())
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ManagedTor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawns `mastercoin-shielded-wallet` with an encrypted `--wallet-file` (passing the passphrase
/// strictly via `MASTERCOIN_SHIELDED_PASSPHRASE` env, never CLI argv) and optional Tor SOCKS5.
pub fn spawn_shielded_wallet_child(
    shielded_addr: SocketAddr,
    pool_addr: &str,
    token_hex: &str,
    network: &str,
    wallet_file: &Path,
    passphrase: &str,
    socks5_proxy: Option<SocketAddr>,
) -> Result<Child, String> {
    if !is_loopback_addr(&shielded_addr) {
        return Err(format!("refusing non-loopback shielded_addr {}", shielded_addr));
    }
    let norm_net = normalize_desktop_network(network)?;
    let use_socks5 = validate_pool_target(pool_addr, socks5_proxy)?;
    if passphrase.is_empty() {
        return Err("passphrase must not be empty".to_string());
    }
    let bin = find_sibling_binary("mastercoin-shielded-wallet").ok_or_else(|| {
        "mastercoin-shielded-wallet binary not found next to mastercoin-desktop or in PATH"
            .to_string()
    })?;
    if let Some(parent) = wallet_file.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--bind",
        &shielded_addr.to_string(),
        "--pool",
        pool_addr.trim(),
        "--network",
        norm_net,
    ]);
    cmd.arg("--wallet-file").arg(wallet_file);
    // Pass both the Bearer token and passphrase strictly via environment (never CLI argv / ps).
    cmd.env("MASTERCOIN_SHIELDED_TOKEN_HEX", token_hex);
    cmd.env("MASTERCOIN_SHIELDED_PASSPHRASE", passphrase);
    if use_socks5 {
        if let Some(socks5) = socks5_proxy {
            cmd.args(["--socks5", &socks5.to_string()]);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch {}: {}", bin.display(), e))
}

/// Generates a fresh 256-bit (64 lowercase hex chars) loopback Bearer token.
pub fn generate_random_hex_32() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    fill_os_random(&mut bytes)?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

/// Validates a `--pool-addr` target for managed `mastercoin-shielded-wallet`.
///
/// Accepts either:
/// - a loopback `SocketAddr` (`127.0.0.1:port` or `[::1]:port`), returning `use_socks5 = false`
///   (since Tor exits reject `127.0.0.1` by default), or
/// - a Tor v3 `.onion:port` hidden service when `socks5_proxy.is_some()`, returning `use_socks5 = true`
///   (fail-closed if `--socks5` is not configured, per RFC 7686).
pub fn validate_pool_target(
    pool_addr: &str,
    socks5_proxy: Option<SocketAddr>,
) -> Result<bool, String> {
    let trimmed = pool_addr.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("invalid --pool-addr (empty or contains whitespace/control chars)".to_string());
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if !is_loopback_addr(&sock) {
            return Err(format!(
                "refusing non-loopback clearnet --pool-addr {} (use loopback or .onion with --socks5)",
                sock
            ));
        }
        return Ok(false);
    }
    // Check host:port form for RFC 7686 .onion hidden service.
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!("invalid --pool-addr '{}' (expected host:port)", trimmed));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in --pool-addr '{}'", trimmed))?;
    if port == 0 {
        return Err(format!("invalid port 0 in --pool-addr '{}'", trimmed));
    }
    let lower_host = host.to_ascii_lowercase();
    if lower_host.ends_with(".onion") && lower_host.len() > ".onion".len() {
        let valid_chars = lower_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !valid_chars || lower_host.starts_with('.') || lower_host.contains("..") {
            return Err(format!("invalid .onion hostname in --pool-addr '{}'", trimmed));
        }
        if socks5_proxy.is_none() {
            return Err(format!(
                "refusing .onion --pool-addr '{}' without --socks5 <127.0.0.1:port> (fail-closed RFC 7686)",
                trimmed
            ));
        }
        return Ok(true);
    }
    Err(format!(
        "refusing non-loopback --pool-addr '{}' (use loopback SocketAddr or .onion:port with --socks5)",
        trimmed
    ))
}

/// Locates a sibling Mastercoin binary next to `mastercoin-desktop` first,
/// falling back to `PATH`. Automatically appends `.exe` on Windows.
pub fn find_sibling_binary(base_name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let bin_name = if base_name.ends_with(".exe") {
        base_name.to_string()
    } else {
        format!("{}.exe", base_name)
    };
    #[cfg(not(windows))]
    let bin_name = base_name.to_string();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(&bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(&bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn tcp_reachable(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

/// How `--managed` should treat the local shielded wallet daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedWalletLaunch {
    /// Encrypted wallet file exists and a passphrase is available: start it now.
    SpawnPersistent,
    /// No saved wallet yet: leave the daemon down so the UI can run first-time setup.
    DeferToUiSetup,
    /// Saved wallet exists but is locked: leave the daemon down so the UI can unlock.
    DeferToUiUnlock,
}

/// Decide whether `--managed` may spawn `mastercoin-shielded-wallet`.
///
/// First-time users must see Create / Import instead of an ephemeral in-memory
/// wallet. Returning users without a process passphrase unlock in the UI.
pub fn managed_wallet_launch(
    wallet_file: Option<&Path>,
    passphrase: Option<&str>,
) -> ManagedWalletLaunch {
    let pass_ready = passphrase.map(|s| !s.is_empty()).unwrap_or(false);
    match wallet_file {
        Some(path) if path.is_file() && pass_ready => ManagedWalletLaunch::SpawnPersistent,
        Some(path) if path.is_file() => ManagedWalletLaunch::DeferToUiUnlock,
        _ => ManagedWalletLaunch::DeferToUiSetup,
    }
}

/// Supervises child daemons started by `mastercoin-desktop --managed`.
/// All spawned children are cleanly terminated on `Drop`.
pub struct ManagedDaemons {
    children: Vec<(String, Child)>,
}

impl ManagedDaemons {
    pub fn start(cfg: &mut DesktopConfig, pool_addr: &str) -> Result<Self, String> {
        cfg.validate()?;
        let use_socks5 = validate_pool_target(pool_addr, cfg.socks5_proxy)?;

        let mut children = Vec::new();

        // Ensure a fresh 256-bit loopback Bearer token exists for managed shielded wallet.
        if cfg.shielded_token_hex.is_none() {
            cfg.shielded_token_hex = Some(generate_random_hex_32()?);
        }

        // Persist to the default per-network wallet path so first-run setup and
        // later unlocks share one encrypted file.
        if cfg.shielded_wallet_file.is_none() {
            cfg.shielded_wallet_file = Some(default_wallet_file_path(&cfg.network)?);
        }

        let launch = managed_wallet_launch(
            cfg.shielded_wallet_file.as_deref(),
            cfg.shielded_wallet_passphrase.as_deref(),
        );

        // Auto-start mastercoin-shielded-wallet only when an encrypted wallet can
        // be opened. Never spawn an ephemeral in-memory wallet: that skipped the
        // first-run Create / Import flow and left keys unrestorable after exit.
        if !tcp_reachable(cfg.shielded_addr) {
            match launch {
                ManagedWalletLaunch::DeferToUiSetup => {
                    println!(
                        "  [managed] no saved wallet yet — create or import one in the desktop UI"
                    );
                }
                ManagedWalletLaunch::DeferToUiUnlock => {
                    println!(
                        "  [managed] saved wallet is locked — unlock it in the desktop UI"
                    );
                }
                ManagedWalletLaunch::SpawnPersistent => {
                    if let Some(bin) = find_sibling_binary("mastercoin-shielded-wallet") {
                        let tok = cfg.shielded_token_hex.as_deref().unwrap_or("");
                        let wf = cfg
                            .shielded_wallet_file
                            .as_ref()
                            .expect("persistent launch requires a wallet file");
                        let pass = cfg
                            .shielded_wallet_passphrase
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                "--shielded-wallet-file requires MASTERCOIN_SHIELDED_PASSPHRASE env"
                                    .to_string()
                            })?;
                        let mut cmd = Command::new(&bin);
                        cmd.args([
                            "--bind",
                            &cfg.shielded_addr.to_string(),
                            "--pool",
                            pool_addr.trim(),
                            "--network",
                            &cfg.network,
                        ]);
                        // Pass Bearer token strictly via environment (never CLI argv / ps).
                        cmd.env("MASTERCOIN_SHIELDED_TOKEN_HEX", tok);
                        cmd.arg("--wallet-file").arg(wf);
                        // Pass passphrase via environment (never CLI argv / ps table).
                        cmd.env("MASTERCOIN_SHIELDED_PASSPHRASE", pass);
                        if use_socks5 {
                            if let Some(socks5) = cfg.socks5_proxy {
                                cmd.args(["--socks5", &socks5.to_string()]);
                            }
                        }
                        match cmd
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                        {
                            Ok(child) => {
                                println!(
                                    "  [managed] started mastercoin-shielded-wallet (pid {}) on {}{} [encrypted wallet: {}]",
                                    child.id(),
                                    cfg.shielded_addr,
                                    if use_socks5 {
                                        cfg.socks5_proxy
                                            .map(|s| format!(" via Tor SOCKS5 {}", s))
                                            .unwrap_or_default()
                                    } else {
                                        String::new()
                                    },
                                    wf.display(),
                                );
                                children.push(("mastercoin-shielded-wallet".to_string(), child));
                            }
                            Err(e) => {
                                eprintln!(
                                    "  [managed] warning: failed to launch {}: {}",
                                    bin.display(),
                                    e
                                );
                            }
                        }
                    } else {
                        eprintln!("  [managed] note: mastercoin-shielded-wallet binary not found next to executable or in PATH");
                    }
                }
            }
        }

        Ok(Self { children })
    }

    pub fn stop_all(&mut self) {
        for (_name, mut child) in self.children.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ManagedDaemons {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_token_is_64_lowercase_hex_and_unique() {
        let t1 = generate_random_hex_32().unwrap();
        let t2 = generate_random_hex_32().unwrap();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(t1, t2);
    }

    #[test]
    fn sibling_binary_lookup_returns_none_for_missing_binary() {
        assert!(find_sibling_binary("definitely-not-a-real-mastercoin-binary-xyz").is_none());
    }

    #[test]
    fn pool_target_allows_loopback_and_tor_onion_fail_closed() {
        let socks = Some("127.0.0.1:9050".parse().unwrap());
        assert_eq!(validate_pool_target("127.0.0.1:18700", None).unwrap(), false);
        assert_eq!(validate_pool_target("127.0.0.1:18700", socks).unwrap(), false);

        // .onion requires --socks5 (fail-closed RFC 7686)
        assert!(validate_pool_target("mastercoinpooltest123456.onion:18700", None).is_err());
        assert_eq!(
            validate_pool_target("mastercoinpooltest123456.onion:18700", socks).unwrap(),
            true
        );

        // Non-loopback clearnet IPs and hostnames rejected
        assert!(validate_pool_target("192.168.1.5:18700", socks).is_err());
        assert!(validate_pool_target("pool.example.com:18700", socks).is_err());
        assert!(validate_pool_target("bad.onion:0", socks).is_err());
        assert!(validate_pool_target(".onion:18700", socks).is_err());
    }

    #[test]
    fn managed_wallet_launch_defers_first_run_and_locked_wallets() {
        let missing = PathBuf::from("/tmp/mastercoin-managed-launch-missing-wallet.mcw");
        let _ = std::fs::remove_file(&missing);
        assert_eq!(
            managed_wallet_launch(None, None),
            ManagedWalletLaunch::DeferToUiSetup
        );
        assert_eq!(
            managed_wallet_launch(Some(&missing), Some("passphrase")),
            ManagedWalletLaunch::DeferToUiSetup
        );

        let dir = std::env::temp_dir().join(format!(
            "mastercoin-managed-launch-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let saved = dir.join("regtest-shielded.mcw");
        std::fs::write(&saved, b"MCW1-test").unwrap();
        assert_eq!(
            managed_wallet_launch(Some(&saved), None),
            ManagedWalletLaunch::DeferToUiUnlock
        );
        assert_eq!(
            managed_wallet_launch(Some(&saved), Some("")),
            ManagedWalletLaunch::DeferToUiUnlock
        );
        assert_eq!(
            managed_wallet_launch(Some(&saved), Some("passphrase")),
            ManagedWalletLaunch::SpawnPersistent
        );
        let _ = std::fs::remove_file(&saved);
        let _ = std::fs::remove_dir(&dir);
    }
}
