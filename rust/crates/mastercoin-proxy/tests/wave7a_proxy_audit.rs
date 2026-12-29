//! Wave 7A Adversarial Security Audit Regression Suite (`mastercoin-proxy`).
//!
//! Covers:
//! 1. HIGH #5: wallet-scoped `omni_listtransactions` is excluded from READ_ALLOWLIST.
//! 2. LOW-MED #15: `ProxyConfig` `Debug` impl redacts `backend_rpc_auth`.
//! 3. MEDIUM #13: RFC 9112 HTTP parser rejects `Content-Length: +42`, pre-colon header whitespace,
//!    unknown HTTP versions, and trailing request-line tokens.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use mastercoin_proxy::allowlist::classify_method;
use mastercoin_proxy::auth::hash_api_key;
use mastercoin_proxy::config::{BroadcastConfig, KeyEntry, LimitsConfig, ProxyConfig};
use mastercoin_proxy::server::{spawn_server, ProxyState};

fn raw_exchange(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req).unwrap();
    let _ = s.flush();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).to_string()
}

#[test]
fn wave7a_proxy_excludes_wallet_rpc_redacts_debug_and_rejects_smuggling_headers() {
    // HIGH #5: omni_listtransactions is wallet-scoped and must never be allowlisted
    assert_eq!(classify_method("omni_listtransactions"), None);

    // LOW-MED #15: ProxyConfig Debug must redact backend_rpc_auth
    let dummy_backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = dummy_backend.local_addr().unwrap();
    let raw_key = "wave7a-proxy-audit-key-0123456789";
    let hash = hash_api_key(raw_key);
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        behind_tls_proxy: false,
        backend_addr,
        backend_rpc_auth: "rpcuser:super-secret-rpc-pass-999".to_string(),
        keys: vec![KeyEntry::from_hash_hex("audit", &hash, true, false, 600, 0).unwrap()],
        limits: LimitsConfig::default(),
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("super-secret-rpc-pass-999"),
        "ProxyConfig Debug leaked backend_rpc_auth: {dbg}"
    );
    assert!(dbg.contains("<redacted>"));

    // MEDIUM #13: Live socket RFC 9112 parser rejects smuggling differentials with 400 Bad Request
    let state = Arc::new(ProxyState::new(cfg).unwrap());
    let srv = spawn_server(state).unwrap();

    for (label, raw) in [
        (
            "signed Content-Length +42",
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\nConnection: close\r\n\r\n{}".as_slice(),
        ),
        (
            "pre-colon whitespace in header name",
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 2\r\nConnection: close\r\n\r\n{}".as_slice(),
        ),
        (
            "invalid HTTP version",
            b"POST / HTTP/9.9\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".as_slice(),
        ),
        (
            "trailing token in request line",
            b"POST / HTTP/1.1 EXTRA\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".as_slice(),
        ),
    ] {
        let resp = raw_exchange(srv.local_addr, raw);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "{label} must be rejected with 400 Bad Request, got: {resp}"
        );
    }

    drop(srv);
}
