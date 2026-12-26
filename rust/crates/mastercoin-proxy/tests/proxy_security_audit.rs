//! Adversarial security regression tests for `mastercoin-proxy` (PROXY-SEC-1 & PROXY-SEC-2).
//!
//! Pure header/framing smuggling cases (bare LF, conflicting auth headers, body without
//! Content-Length, ambiguous TE+CL, trailing chunked data) are tested directly in
//! `server::tests` and `upstream::tests`; this file covers live socket E2E headers & forwarding.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_proxy::auth::hash_api_key;
use mastercoin_proxy::config::{BroadcastConfig, KeyEntry, LimitsConfig, ProxyConfig};
use mastercoin_proxy::server::{spawn_server, ProxyState};
use mastercoin_proxy::upstream::forward_rpc_once;

fn raw_exchange(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req).unwrap();
    let _ = s.flush();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).to_string()
}

fn start_proxy(backend: std::net::SocketAddr) -> (mastercoin_proxy::server::RunningServer, String) {
    let raw_key = "proxy-sec-audit-key-0123456789".to_string();
    let hash = hash_api_key(&raw_key);
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        backend_addr: backend,
        backend_rpc_auth: "user:pass".to_string(),
        behind_tls_proxy: false,
        keys: vec![KeyEntry::from_hash_hex("audit", &hash, true, false, 600, 0).unwrap()],
        limits: LimitsConfig::default(),
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };
    let state = Arc::new(ProxyState::new(cfg).unwrap());
    let srv = spawn_server(state).unwrap();
    (srv, raw_key)
}

#[test]
fn proxy_sec1_emits_no_store_and_nosniff_on_healthz_and_unauthorized() {
    let dummy_backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = dummy_backend.local_addr().unwrap();
    let (srv, _key) = start_proxy(backend_addr);

    // 1. Security headers always present on /healthz.
    let health = raw_exchange(
        srv.local_addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(health.starts_with("HTTP/1.1 200"), "got: {health}");
    assert!(health.contains("Cache-Control: no-store"));
    assert!(health.contains("X-Content-Type-Options: nosniff"));

    // 2. Unauthorized POST returns 401 with Cache-Control: no-store + nosniff.
    let unauth = raw_exchange(
        srv.local_addr,
        b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert!(unauth.starts_with("HTTP/1.1 401"), "got: {unauth}");
    assert!(unauth.contains("Cache-Control: no-store"));
    assert!(unauth.contains("X-Content-Type-Options: nosniff"));

    srv.shutdown();
}

#[test]
fn proxy_sec2_upstream_forwards_canonical_json_response() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        // Read full HTTP request (headers + Content-Length body) before replying so
        // Windows never emits a TCP RST (os error 10053) for unread request bytes.
        let mut req = Vec::new();
        let mut tmp = [0u8; 512];
        let mut expected_total: Option<usize> = None;
        while let Ok(n) = s.read(&mut tmp) {
            if n == 0 {
                break;
            }
            req.extend_from_slice(&tmp[..n]);
            if expected_total.is_none() {
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&req[..pos]);
                    let cl = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
            }
            if let Some(tot) = expected_total {
                if req.len() >= tot {
                    break;
                }
            }
        }
        let body = br#"{"result":"ok","error":null,"id":1}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes());
        let _ = s.write_all(body);
        let _ = s.flush();
        let _ = s.shutdown(std::net::Shutdown::Write);
    });
    let ok = forward_rpc_once(a, "u:p", b"{}", Duration::from_secs(3), 4096)
        .expect("canonical upstream response must succeed");
    assert_eq!(ok.status_code, 200);
    assert_eq!(ok.body, br#"{"result":"ok","error":null,"id":1}"#);
    let _ = h.join();
}
