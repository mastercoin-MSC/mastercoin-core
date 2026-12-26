use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use mastercoin_proxy::auth::hash_api_key;
use mastercoin_proxy::{
    spawn_server, BroadcastConfig, KeyEntry, LimitsConfig, ProxyConfig, ProxyState,
};
use mastercoin_wire::{hex, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

fn send_http(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(raw_req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, head.to_string(), body.to_string())
}

fn post_rpc(addr: SocketAddr, api_key: Option<&str>, body: &str) -> (u16, String, String) {
    let auth_hdr = match api_key {
        Some(k) => format!("Authorization: Bearer {}\r\n", k),
        None => String::new(),
    };
    let req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        auth_hdr,
        body.len(),
        body
    );
    send_http(addr, &req)
}

fn spawn_mock_backend(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let mut s = conn;
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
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
            if req.is_empty() {
                continue;
            }
            let req_text = String::from_utf8_lossy(&req);
            // Only count HTTP POSTs (ignore /readyz TCP probes)
            if req_text.starts_with("POST ") {
                hits.fetch_add(1, Ordering::SeqCst);
                assert!(
                    req_text.contains("Authorization: Basic "),
                    "proxy must send Basic Auth to backend"
                );
                let body = r#"{"result":"mock-ok","error":null,"id":1}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    });
    addr
}

fn minimal_valid_tx_hex() -> String {
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::from_display_hex(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                0,
            )
            .unwrap(),
            script_sig: vec![],
            sequence: DEFAULT_SEQUENCE,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value: 1_620,
            script_pubkey: vec![0xa9, 0x14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 0x87],
        }],
        lock_time: 0,
    };
    hex::encode(&tx.serialize())
}

#[test]
fn test_startup_validation_refuses_unsafe_configs() {
    let base = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        behind_tls_proxy: false,
        backend_addr: "127.0.0.1:18332".parse().unwrap(),
        backend_rpc_auth: "omniuser:strongpass".to_string(),
        keys: vec![],
        limits: LimitsConfig::default(),
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };
    // Empty keys refused
    assert!(base.validate().is_err());

    // Default test:test refused
    let mut bad_auth = base.clone();
    bad_auth.keys.push(
        KeyEntry::from_hash_hex("k1", &hash_api_key("secret"), true, false, 600, 0).unwrap(),
    );
    bad_auth.backend_rpc_auth = "test:test".to_string();
    assert!(bad_auth.validate().is_err());

    // Non-loopback without TLS proxy refused
    let mut bad_bind = bad_auth.clone();
    bad_bind.backend_rpc_auth = "omniuser:strongpass".to_string();
    bad_bind.listen_addr = "0.0.0.0:8332".parse().unwrap();
    assert!(bad_bind.validate().is_err());
    bad_bind.behind_tls_proxy = true;
    assert!(bad_bind.validate().is_ok());
}

#[test]
fn test_proxy_end_to_end_security_and_error_codes() {
    let backend_hits = Arc::new(AtomicUsize::new(0));
    let backend_addr = spawn_mock_backend(Arc::clone(&backend_hits));

    let read_key = "read-only-secret-key";
    let bcast_key = "broadcast-secret-key";

    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        behind_tls_proxy: false,
        backend_addr,
        backend_rpc_auth: "omniuser:strongpass".to_string(),
        keys: vec![
            KeyEntry::from_hash_hex("reader", &hash_api_key(read_key), true, false, 600, 0)
                .unwrap(),
            KeyEntry::from_hash_hex("broadcaster", &hash_api_key(bcast_key), true, true, 600, 3)
                .unwrap(),
        ],
        limits: LimitsConfig {
            request_bytes: 512, // small cap to test 413
            ..LimitsConfig::default()
        },
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };

    let state = Arc::new(ProxyState::new(cfg).unwrap());
    let server = spawn_server(state).unwrap();
    let addr = server.local_addr;

    // 1. /healthz and /readyz
    let (st, _, body) = send_http(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 200);
    assert!(body.contains("\"ok\""));

    let (st, _, body) = send_http(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 200);
    assert!(body.contains("\"ready\":true"));

    // 2. Unauthenticated -> 401
    let (st, _, _) = post_rpc(addr, None, r#"{"jsonrpc":"2.0","id":1,"method":"omni_getinfo"}"#);
    assert_eq!(st, 401);

    // 3. Oversized request -> 413
    let huge = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"omni_getinfo","pad":"{}"}}"#, "a".repeat(600));
    let (st, _, _) = post_rpc(addr, Some(read_key), &huge);
    assert_eq!(st, 413);

    // 4. Malformed JSON -> -32700
    let (st, _, body) = post_rpc(addr, Some(read_key), r#"{"jsonrpc":"2.0", broken"#);
    assert_eq!(st, 400);
    assert!(body.contains("-32700"));

    // 5. Batch JSON-RPC -> -32600
    let (st, _, body) = post_rpc(
        addr,
        Some(read_key),
        r#"[{"jsonrpc":"2.0","id":1,"method":"omni_getinfo"}]"#,
    );
    assert_eq!(st, 400);
    assert!(body.contains("-32600"));

    // 6. Disallowed wallet method -> -32601 (never 500, never hits backend)
    let (st, _, body) = post_rpc(
        addr,
        Some(read_key),
        r#"{"jsonrpc":"2.0","id":7,"method":"omni_getwalletbalances","params":[]}"#,
    );
    assert_eq!(st, 200);
    assert!(body.contains("-32601"));
    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

    // 7. Read-only key calling sendrawtransaction -> 403 Forbidden
    let tx_hex = minimal_valid_tx_hex();
    let send_body = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"sendrawtransaction","params":["{}"]}}"#,
        tx_hex
    );
    let (st, _, _) = post_rpc(addr, Some(read_key), &send_body);
    assert_eq!(st, 403);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

    // 8. Allowed read (estimatesmartfee) -> 200 and hits backend
    let (st, _, body) = post_rpc(
        addr,
        Some(read_key),
        r#"{"jsonrpc":"2.0","id":1,"method":"estimatesmartfee","params":[6]}"#,
    );
    assert_eq!(st, 200);
    assert!(body.contains("mock-ok"));
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

    // 9. Broadcast with malformed tx hex -> -32602 locally, never hits backend
    let (st, _, body) = post_rpc(
        addr,
        Some(bcast_key),
        r#"{"jsonrpc":"2.0","id":3,"method":"sendrawtransaction","params":["not_valid_hex"]}"#,
    );
    assert_eq!(st, 200);
    assert!(body.contains("-32602"));
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

    // 10. Valid broadcast succeeds up to broadcast_per_min=2, then 3rd hits 429 + Retry-After
    let (st, _, _) = post_rpc(addr, Some(bcast_key), &send_body);
    assert_eq!(st, 200);
    let (st, _, _) = post_rpc(addr, Some(bcast_key), &send_body);
    assert_eq!(st, 200);
    // Notice: rate-limit check runs before local tx check; 3rd broadcast hits 429
    let (st, head, _) = post_rpc(addr, Some(bcast_key), &send_body);
    assert_eq!(st, 429);
    assert!(head.contains("Retry-After:"));
    // Backend was hit only for the 1 read + 2 valid broadcasts (no retries)
    assert_eq!(backend_hits.load(Ordering::SeqCst), 3);

    server.shutdown();
}

#[test]
fn test_backend_down_returns_502_and_readyz_503() {
    // Bind and immediately drop a listener to guarantee an unused loopback port
    let dead_addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    let bcast_key = "bcast-down-test";
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        behind_tls_proxy: false,
        backend_addr: dead_addr,
        backend_rpc_auth: "omniuser:strongpass".to_string(),
        keys: vec![
            KeyEntry::from_hash_hex("b1", &hash_api_key(bcast_key), true, true, 600, 30).unwrap(),
        ],
        limits: LimitsConfig::default(),
        broadcast: BroadcastConfig::default(),
        zmq: None,
    };

    let state = Arc::new(ProxyState::new(cfg).unwrap());
    let server = spawn_server(state).unwrap();

    let (st, _, _) = send_http(server.local_addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(st, 503);

    let send_body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"sendrawtransaction","params":["{}"]}}"#,
        minimal_valid_tx_hex()
    );
    let (st, _, _) = post_rpc(server.local_addr, Some(bcast_key), &send_body);
    assert_eq!(st, 502);

    server.shutdown();
}
