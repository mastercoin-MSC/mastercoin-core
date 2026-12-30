//! B-2 regression: Desktop must refuse or correctly classify canonical
//! StarkPrivate recipients instead of treating them as Hybrid-PQ pool addresses.

use mastercoin_desktop::{
    handle_easy_exchange_quote, normalize_shielded_send_body_for_network, spawn_desktop_server,
    DesktopConfig,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

const V0_MAINNET: &str = "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6";
const V0_SIGNET: &str = "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu";
const V0_TESTNET: &str = "tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0";

fn http_post(
    addr: std::net::SocketAddr,
    session_token: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect desktop");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nX-Mastercoin-Session: {session_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    let status = buf
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let payload = buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, payload)
}

#[test]
fn b2_desktop_refuses_stark_private_hybrid_pq_send_and_classifies_exchange() {
    let err = normalize_shielded_send_body_for_network(
        &format!(r#"{{"address":"{V0_MAINNET}","asset_id":1,"amount":100}}"#),
        "mainnet",
    )
    .expect_err("canonical StarkPrivate must not enter Hybrid-PQ send");
    assert!(err.contains("StarkPrivate"), "{err}");

    let mut cfg = DesktopConfig::default();
    cfg.network = "mainnet".to_string();
    cfg.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());
    let quote = handle_easy_exchange_quote(
        &format!(
            r#"{{"from_rail":"evm","from_asset":"USDT","amount_atomic":"100000000","destination_input":"mastercoin:{V0_MAINNET}","preset":"lowest_cost_private","user_has_zero_native_gas":true}}"#
        ),
        &cfg,
    )
    .expect("canonical StarkPrivate exchange quote");
    assert!(
        quote.contains("\"dest_rail\":\"mastercoin-plonky3-private\""),
        "{quote}"
    );
    assert!(quote.contains("MSC-PRIVATE"), "{quote}");
    assert!(
        !quote.contains("\"dest_rail\":\"mastercoin-shielded\""),
        "{quote}"
    );

    let mut signet_cfg = cfg.clone();
    signet_cfg.network = "signet".to_string();
    let signet_quote = handle_easy_exchange_quote(
        &format!(
            r#"{{"from_rail":"evm","from_asset":"USDT","amount_atomic":"100000000","destination_input":"mastercoin:{V0_SIGNET}","preset":"lowest_cost_private"}}"#
        ),
        &signet_cfg,
    )
    .expect("Signet StarkPrivate URI must classify");
    assert!(
        signet_quote.contains("\"dest_rail\":\"mastercoin-plonky3-private\""),
        "{signet_quote}"
    );

    assert!(handle_easy_exchange_quote(
        r#"{"from_rail":"evm","from_asset":"USDT","amount_atomic":"100000000","destination_input":"mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","preset":"lowest_cost_private"}"#,
        &cfg,
    )
    .is_err());
}

#[test]
fn b2_signet_smsc1_hits_qsb_shielded_bridge_guard() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = r#"{"result":{"ok":true},"error":null,"id":"desktop-qsb"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let mut cfg = DesktopConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.network = "signet".to_string();
    cfg.qsb_rpc_addr = Some(rpc_addr);
    cfg.qsb_rpc_user = Some("rpcu".to_string());
    cfg.qsb_rpc_pass = Some("rpcp".to_string());
    let mut srv = spawn_desktop_server(cfg).expect("desktop server");

    let txid = "11".repeat(32);
    let (st, body) = http_post(
        srv.listen_addr,
        srv.session_token(),
        "/api/v1/qsb/export-grind",
        &format!(r#"{{"txid":"{txid}","vout":0,"destination":"{V0_SIGNET}","provider":"runpod"}}"#),
    );
    assert_eq!(st, 400, "{body}");
    assert!(
        body.contains("\"requires_shielded_bridge\":true"),
        "Signet smsc1 must not reach L1 exportqsbgrind: {body}"
    );

    let (st_tmsc, body_tmsc) = http_post(
        srv.listen_addr,
        srv.session_token(),
        "/api/v1/uri/parse",
        &format!(r#"{{"uri":"mastercoin:{V0_TESTNET}"}}"#),
    );
    assert_eq!(st_tmsc, 400, "{body_tmsc}");

    let (st_smsc, body_smsc) = http_post(
        srv.listen_addr,
        srv.session_token(),
        "/api/v1/uri/parse",
        &format!(r#"{{"uri":"mastercoin:{V0_SIGNET}"}}"#),
    );
    assert_eq!(st_smsc, 200, "{body_smsc}");
    assert!(
        body_smsc.contains("\"recipient_kind\":\"stark_private\""),
        "{body_smsc}"
    );
    assert!(body_smsc.contains("\"network\":\"signet\""), "{body_smsc}");

    srv.stop();
}
