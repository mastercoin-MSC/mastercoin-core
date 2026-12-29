//! E2E & adversarial tests for the Mastercoin Private Perps MCP tools
//! (`perps_health`, `perps_book`, `perps_solvency`, `perps_checkpoint`,
//! `perps_build_order_intent`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_mcp::{handle_mcp_line, perps_session_order_digest, McpConfig};
use mastercoin_wire::hex;

struct MockPerpsServer {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockPerpsServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock perps");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let (status, body) = match first {
                            l if l.starts_with("GET /health ") => (
                                "200 OK",
                                r#"{"ok":true,"market":"BTC-USD","protocol_fee_bps":0,"mark_price":95000}"#,
                            ),
                            l if l.starts_with("GET /book ") => (
                                "200 OK",
                                r#"{"market":"BTC-USD","bids":[[94950,5]],"asks":[[95050,4]]}"#,
                            ),
                            l if l.starts_with("GET /solvency ") => (
                                "200 OK",
                                r#"{"ok":true,"protocol_fee_bps":0,"sum_position":0,"total_equity":1000000}"#,
                            ),
                            l if l.starts_with("GET /checkpoint ") => (
                                "200 OK",
                                r#"{"ok":true,"epoch":7,"op_return_len":76,"op_return_hex":"4d43505031"}"#,
                            ),
                            _ => ("404 Not Found", r#"{"error":"not found"}"#),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockPerpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn perps_mcp_tools_list_and_read_only_relays_work_over_loopback() {
    let srv = MockPerpsServer::start();
    let mut cfg = McpConfig::default();
    cfg.perps_addr = srv.addr;
    cfg.validate().expect("loopback perps_addr valid");

    // tools/list advertises all 5 Private Perps tools
    let list = handle_mcp_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, &cfg)
        .expect("list response");
    for name in [
        "perps_health",
        "perps_book",
        "perps_solvency",
        "perps_checkpoint",
        "perps_build_order_intent",
    ] {
        assert!(list.contains(name), "missing tool '{name}' in tools/list");
    }

    // mastercoin_status reports perps_engine reachable
    let st = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mastercoin_status","arguments":{}}}"#,
        &cfg,
    )
    .unwrap();
    assert!(st.contains("perps_engine"));
    assert!(st.contains(&srv.addr.to_string()));

    // Read-only relays succeed
    let h = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"perps_health","arguments":{}}}"#,
        &cfg,
    )
    .unwrap();
    assert!(h.contains(r#"\"isError\":false"#) || h.contains(r#""isError":false"#));
    assert!(h.contains("BTC-USD"));
    assert!(h.contains("protocol_fee_bps"));

    let b = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"perps_book","arguments":{}}}"#,
        &cfg,
    )
    .unwrap();
    assert!(b.contains("94950"));

    let s = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"perps_solvency","arguments":{}}}"#,
        &cfg,
    )
    .unwrap();
    assert!(s.contains("total_equity"));

    let c = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"perps_checkpoint","arguments":{}}}"#,
        &cfg,
    )
    .unwrap();
    assert!(c.contains("4d43505031"));
}

#[test]
fn perps_build_order_intent_digest_parity_and_adversarial_guards() {
    let mut cfg = McpConfig::default();
    cfg.network = "signet".to_string();
    cfg.allow_mainnet = false;

    let acct = "11".repeat(32);
    let acct_bytes = [0x11u8; 32];

    // Signet preview succeeds and emits canonical BIP-340 digest
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"perps_build_order_intent","arguments":{{"market_symbol":"BTC-USD","account_hex":"{acct}","side":"buy","price":95000,"size":10,"tif":"Gtc","reduce_only":false,"nonce":1}}}}}}"#
    );
    let resp = handle_mcp_line(&req, &cfg).unwrap();
    let expected_digest = hex::encode(&perps_session_order_digest(
        "signet",
        "BTC-USD",
        &acct_bytes,
        1,
        95000,
        10,
        1,
        false,
        1,
    ));
    assert!(resp.contains(r#""isError":false"#), "unexpected error: {resp}");
    assert!(
        resp.contains(&expected_digest),
        "digest mismatch: expected {expected_digest} in {resp}"
    );
    assert!(resp.contains("mastercoin-perps-order-v1"));

    // Mainnet refused when allow_mainnet == false (both via is_mainnet:true and network_tag:"mainnet")
    let req_main = format!(
        r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"perps_build_order_intent","arguments":{{"market_symbol":"BTC-USD","account_hex":"{acct}","side":"sell","price":95000,"size":10,"nonce":2,"is_mainnet":true}}}}}}"#
    );
    let r_main = handle_mcp_line(&req_main, &cfg).unwrap();
    assert!(r_main.contains(r#""isError":true"#));
    assert!(r_main.contains("--allow-mainnet"));

    let req_main_tag = format!(
        r#"{{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{{"name":"perps_build_order_intent","arguments":{{"network_tag":"mainnet","market_symbol":"BTC-USD","account_hex":"{acct}","side":"sell","price":95000,"size":10,"nonce":2}}}}}}"#
    );
    let r_main_tag = handle_mcp_line(&req_main_tag, &cfg).unwrap();
    assert!(r_main_tag.contains(r#""isError":true"#));

    // Secret-like argument rejected fail-closed
    let req_secret = format!(
        r#"{{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{{"name":"perps_build_order_intent","arguments":{{"market_symbol":"BTC-USD","account_hex":"{acct}","side":"buy","price":95000,"size":10,"nonce":1,"private_key":"deadbeef"}}}}}}"#
    );
    let r_secret = handle_mcp_line(&req_secret, &cfg).unwrap();
    assert!(r_secret.contains(r#""isError":true"#));
    assert!(r_secret.contains("REFUSED"));

    // Zero account, zero price, invalid side, CRLF network_tag all rejected
    for bad_args in [
        format!(r#"{{"market_symbol":"BTC-USD","account_hex":"{}","side":"buy","price":95000,"size":10,"nonce":1}}"#, "00".repeat(32)),
        format!(r#"{{"market_symbol":"BTC-USD","account_hex":"{acct}","side":"buy","price":0,"size":10,"nonce":1}}"#),
        format!(r#"{{"market_symbol":"BTC-USD","account_hex":"{acct}","side":"short","price":95000,"size":10,"nonce":1}}"#),
        format!(r#"{{"network_tag":"signet\r\nX","market_symbol":"BTC-USD","account_hex":"{acct}","side":"buy","price":95000,"size":10,"nonce":1}}"#),
    ] {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{{"name":"perps_build_order_intent","arguments":{bad_args}}}}}"#
        );
        let r = handle_mcp_line(&line, &cfg).unwrap();
        assert!(r.contains(r#""isError":true"#), "expected failure for {bad_args}, got {r}");
    }

    // Non-loopback perps_addr refused by both validate() and tool_perps_get
    let mut bad_cfg = McpConfig::default();
    bad_cfg.perps_addr = "10.0.0.5:8890".parse().unwrap();
    assert!(bad_cfg.validate().is_err());
    let r_non_lb = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"perps_health","arguments":{}}}"#,
        &bad_cfg,
    )
    .unwrap();
    assert!(r_non_lb.contains(r#""isError":true"#));
    assert!(r_non_lb.contains("non-loopback"));
}
