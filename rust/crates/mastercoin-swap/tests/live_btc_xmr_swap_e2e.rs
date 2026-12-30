//! End-to-end live BTC Taproot <-> Monero atomic swap tests covering:
//! - `MakerSwapServer` live `POST /swap/fund_btc` + `POST /swap/claim_presig` + `POST /swap/settle`
//! - `TakerSwapClient::execute_live_btc_xmr_swap` (F2 funding order, 712-F2 dual-key refund presig,
//!   F3 >= 6 BTC confs before XMR sweep, crash-safe `SwapJournal` persistence on both Maker & Taker)
//! - `claim_presig` idempotency + 409 conflict rejection on destination overwrite
//! - Compiled `mastercoin-swap` CLI (`quote`, live `taker-swap`, fail-closed partial live flags,
//!   `list-swaps`, and `watchtower --once`)

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    maker_operator_token_hash, LiveBtcXmrTakerParams, MakerConfig, MakerLiveBackend,
    MakerSwapServer, TakerSwapClient,
};

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::journal::{SwapJournal, SwapPhase};
use mastercoin_swap::monero_leg::{
    encode_monero_standard_address, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

const SAFE_CSV_BLOCKS: u32 = 144;

/// Read a whole HTTP/1.1 request (headers + Content-Length body)
/// before answering. A single short read can leave unread request
/// bytes in the socket when it closes, which Winsock turns into an
/// RST (os error 10053 WSAECONNABORTED) inside the client's later
/// reads — deterministic under Windows debug runs.
fn read_framed_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut want_total: Option<usize> = None;
    while want_total.map(|w| raw.len() < w).unwrap_or(true) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if want_total.is_none() {
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let mut body_len = 0usize;
                        for line in String::from_utf8_lossy(&raw[..hdr_end]).lines() {
                            if let Some(v) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                body_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        want_total = Some(hdr_end + 4 + body_len);
                    }
                }
            }
            Err(_) => break,
        }
    }
    raw
}

/// Half-close after responding and drain, so the client sees a
/// clean FIN after the response, never an RST.
fn finish_mock_response(stream: &mut std::net::TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut sink = [0u8; 1024];
    while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
}

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let raw = read_framed_http_request(&mut stream);
                        let req = String::from_utf8_lossy(&raw).to_string();
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let resp_body = handler(body);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        finish_mock_response(&mut stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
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

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Default)]
struct MockBtcNode {
    height: u64,
    /// txid -> (spk_hex, value_sats, spent, confs, raw_hex)
    utxos: HashMap<String, (String, u64, bool, u64, String)>,
    claim_txs: HashMap<String, (String, u64)>, // txid -> (raw_hex, confs)
    prepared_txs: HashMap<String, (String, u64, String)>, // txid -> (spk_hex, sats, raw_hex)
    prepare_count: usize,
    send_count: usize,
}

#[derive(Default)]
struct MockXmrNode {
    height: u64,
    transfers: Vec<(String, String, u64)>, // (txid, lock_addr, amount_piconero)
    xmr_confs: u64,
    swept_dests: Vec<String>,
    btc_funded_before_xmr: bool,
}

fn json_str_arg(body: &str, idx: usize) -> Option<String> {
    let p = body.find(r#""params":["#) ?;
    let slice = &body[p + 10..];
    let mut cur = 0usize;
    let mut i = 0usize;
    let bytes = slice.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if cur == idx {
                return Some(slice[start..end].to_string());
            }
            cur += 1;
            i = end + 1;
        } else {
            i += 1;
        }
    }
    None
}

fn spawn_mock_btc_and_xmr(
    btc_amount_sats: u64,
    initial_xmr_confs: u64,
    claim_confs: u64,
) -> (
    MockHttpServer,
    MockHttpServer,
    Arc<Mutex<MockBtcNode>>,
    Arc<Mutex<MockXmrNode>>,
) {
    let btc_state = Arc::new(Mutex::new(MockBtcNode {
        height: 850_000,
        ..Default::default()
    }));
    let xmr_state = Arc::new(Mutex::new(MockXmrNode {
        height: 1_500_000,
        xmr_confs: initial_xmr_confs,
        ..Default::default()
    }));

    let btc_bg = btc_state.clone();
    let btc_server = MockHttpServer::start(move |body| {
        let mut st = btc_bg.lock().unwrap();
        if body.contains(r#""method":"getblockchaininfo""#) {
            return r#"{"result":{"chain":"regtest","blocks":850000},"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        if body.contains(r#""method":"getblockcount""#) {
            return format!(r#"{{"result":{},"error":null,"id":"mastercoin-swap"}}"#, st.height);
        }
        if body.contains(r#""method":"createrawtransaction""#) {
            // params: [[],{"<addr>":<btc>}] -> first quoted string in params is the target address
            let addr_str = json_str_arg(body, 0).expect("createrawtransaction addr");
            let parsed = Address::parse(&addr_str).expect("valid lock addr");
            let spk = parsed.script_pubkey();
            st.prepare_count += 1;
            let mut prev_txid =
                sha256(format!("btc-prep-{}-{}", st.prepare_count, addr_str).as_bytes());
            prev_txid[0] ^= st.prepare_count as u8;
            let unsigned_tx = Transaction {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint {
                        txid: prev_txid,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffe,
                    witness: Vec::new(),
                }],
                outputs: vec![TxOut {
                    value: btc_amount_sats,
                    script_pubkey: spk,
                }],
                lock_time: 0,
            };
            let raw_hex = hex::encode(&unsigned_tx.serialize_legacy());
            return format!(r#"{{"result":"{raw_hex}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"fundrawtransaction""#) {
            let unsigned_hex = json_str_arg(body, 0).expect("fundrawtransaction hex");
            return format!(
                r#"{{"result":{{"hex":"{unsigned_hex}","fee":0.00000500,"changepos":-1}},"error":null,"id":"mastercoin-swap"}}"#
            );
        }
        if body.contains(r#""method":"signrawtransactionwithwallet""#) {
            let funded_hex = json_str_arg(body, 0).expect("signrawtransactionwithwallet hex");
            let raw_bytes = hex::decode(&funded_hex).expect("valid funded hex");
            let mut tx = Transaction::deserialize(&raw_bytes).expect("valid tx");
            // Attach a SegWit witness item so the txid is BIP-141/341 non-malleable.
            for inp in &mut tx.inputs {
                inp.witness = vec![vec![0x30u8; 64]];
            }
            let signed_hex = hex::encode(&tx.serialize());
            let txid = tx.txid_hex();
            let spk_hex = hex::encode(&tx.outputs[0].script_pubkey);
            let sats = tx.outputs[0].value;
            st.prepared_txs
                .insert(txid, (spk_hex, sats, signed_hex.clone()));
            return format!(
                r#"{{"result":{{"hex":"{signed_hex}","complete":true}},"error":null,"id":"mastercoin-swap"}}"#
            );
        }
        if body.contains(r#""method":"sendtoaddress""#) {
            let addr_str = json_str_arg(body, 0).expect("sendtoaddress addr");
            let parsed = Address::parse(&addr_str).expect("valid lock addr");
            let spk = parsed.script_pubkey();
            let spk_hex = hex::encode(&spk);
            st.send_count += 1;
            let mut prev_txid = sha256(format!("btc-in-{}-{}", st.send_count, addr_str).as_bytes());
            prev_txid[0] ^= st.send_count as u8;
            let fund_tx = Transaction {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint {
                        txid: prev_txid,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffe,
                    witness: Vec::new(),
                }],
                outputs: vec![TxOut {
                    value: btc_amount_sats,
                    script_pubkey: spk,
                }],
                lock_time: 0,
            };
            let raw_hex = hex::encode(&fund_tx.serialize_legacy());
            let txid = fund_tx.txid_hex();
            st.utxos
                .insert(txid.clone(), (spk_hex, btc_amount_sats, false, 2, raw_hex));
            return format!(r#"{{"result":"{txid}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"gettransaction""#) {
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if let Some((spk_hex, sats, _, _, _)) = st.utxos.get(&txid).cloned() {
                let btc_str = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
                return format!(
                    r#"{{"result":{{"decoded":{{"vout":[{{"value":{btc_str},"n":0,"scriptPubKey":{{"hex":"{spk_hex}"}}}}]}}}},"error":null,"id":"mastercoin-swap"}}"#
                );
            }
            return r#"{"result":null,"error":{"code":-5,"message":"unknown tx"},"id":"mastercoin-swap"}"#.to_string();
        }
        if body.contains(r#""method":"gettxout""#) {
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if let Some((spk_hex, sats, spent, confs, _)) = st.utxos.get(&txid).cloned() {
                if !spent {
                    let btc_str = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
                    return format!(
                        r#"{{"result":{{"confirmations":{confs},"value":{btc_str},"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"mastercoin-swap"}}"#
                    );
                }
            }
            return r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        if body.contains(r#""method":"sendrawtransaction""#) {
            let raw_hex = json_str_arg(body, 0).expect("raw tx hex");
            let raw_bytes = hex::decode(&raw_hex).expect("valid raw tx hex");
            let tx = Transaction::deserialize(&raw_bytes).expect("valid serialized bitcoin tx");
            let txid = tx.txid_hex();
            if let Some((spk_hex, sats, _)) = st.prepared_txs.remove(&txid) {
                st.send_count += 1;
                st.utxos
                    .insert(txid.clone(), (spk_hex, sats, false, 2, raw_hex));
                return format!(r#"{{"result":"{txid}","error":null,"id":"mastercoin-swap"}}"#);
            }
            if let Some(inp) = tx.inputs.first() {
                let spent_txid = inp.previous_output.display_txid();
                if let Some(entry) = st.utxos.get_mut(&spent_txid) {
                    entry.2 = true;
                }
            }
            st.claim_txs.insert(txid.clone(), (raw_hex, claim_confs));
            return format!(r#"{{"result":"{txid}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"getrawtransaction""#) {
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if let Some((raw_hex, confs)) = st.claim_txs.get(&txid).cloned() {
                if body.contains(",true") {
                    return format!(
                        r#"{{"result":{{"txid":"{txid}","confirmations":{confs}}},"error":null,"id":"mastercoin-swap"}}"#
                    );
                }
                return format!(r#"{{"result":"{raw_hex}","error":null,"id":"mastercoin-swap"}}"#);
            }
            if let Some((_, _, _, confs, raw_hex)) = st.utxos.get(&txid).cloned() {
                if body.contains(",true") {
                    return format!(
                        r#"{{"result":{{"txid":"{txid}","confirmations":{confs}}},"error":null,"id":"mastercoin-swap"}}"#
                    );
                }
                return format!(r#"{{"result":"{raw_hex}","error":null,"id":"mastercoin-swap"}}"#);
            }
            return r#"{"result":null,"error":{"code":-5,"message":"unknown raw tx"},"id":"mastercoin-swap"}"#.to_string();
        }
        r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string()
    });

    let xmr_bg = xmr_state.clone();
    let btc_check = btc_state.clone();
    let xmr_server = MockHttpServer::start(move |body| {
        let mut st = xmr_bg.lock().unwrap();
        if body.contains(r#""get_address""#) {
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"address":"{}"}}}}"#,
                encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x11; 32], &[0x22; 32])
            );
        }
        if body.contains(r#""get_height""#) {
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"height":{}}}}}"#,
                st.height
            );
        }
        if body.contains(r#""transfer""#) {
            // Verify F2 safe funding order: BTC MUST already be funded before XMR moves!
            st.btc_funded_before_xmr = !btc_check.lock().unwrap().utxos.is_empty();
            let addr_marker = r#""address":""#;
            let addr = body
                .find(addr_marker)
                .map(|p| {
                    let s = &body[p + addr_marker.len()..];
                    s[..s.find('"').unwrap_or(s.len())].to_string()
                })
                .unwrap_or_default();
            let amt_marker = r#""amount":"#;
            let amt: u64 = body
                .find(amt_marker)
                .and_then(|p| {
                    let s = &body[p + amt_marker.len()..];
                    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse().ok()
                })
                .unwrap_or(0);
            let txid = hex::encode(&sha256(
                format!("xmr-lock-{}-{}", st.transfers.len(), addr).as_bytes(),
            ));
            st.transfers.push((txid.clone(), addr, amt));
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"tx_hash":"{txid}"}}}}"#
            );
        }
        if body.contains(r#""get_transfers""#) {
            let entries: Vec<String> = st
                .transfers
                .iter()
                .map(|(txid, addr, amt)| {
                    format!(
                        r#"{{"txid":"{txid}","amount":{amt},"confirmations":{},"address":"{addr}"}}"#,
                        st.xmr_confs
                    )
                })
                .collect();
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"in":[{}]}}}}"#,
                entries.join(",")
            );
        }
        if body.contains(r#""sweep_all""#) {
            let addr_marker = r#""address":""#;
            let dest = body
                .find(addr_marker)
                .map(|p| {
                    let s = &body[p + addr_marker.len()..];
                    s[..s.find('"').unwrap_or(s.len())].to_string()
                })
                .unwrap_or_default();
            st.swept_dests.push(dest);
            let sweep_txid = hex::encode(&sha256(
                format!("xmr-sweep-{}", st.swept_dests.len()).as_bytes(),
            ));
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"tx_hash_list":["{sweep_txid}"]}}}}"#
            );
        }
        if body.contains(r#""get_balance""#) {
            return r#"{"id":"0","jsonrpc":"2.0","result":{"balance":500000000000,"unlocked_balance":500000000000}}"#.to_string();
        }
        r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
    });

    (btc_server, xmr_server, btc_state, xmr_state)
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn test_live_btc_xmr_swap_end_to_end_and_claim_presig_immutability() {
    let btc_amount_sats = 100_000u64;
    let xmr_amount_piconero = 500_000_000_000u64;
    // Start XMR at 10 confs and BTC claim at 6 confs (F3 sweep floor).
    let (btc_mock, xmr_mock, btc_state, xmr_state) =
        spawn_mock_btc_and_xmr(btc_amount_sats, 10, 6);

    let maker_journal_dir = unique_temp_dir("mc-live-maker");
    let taker_journal_dir = unique_temp_dir("mc-live-taker");
    let maker_journal = SwapJournal::open(&maker_journal_dir).unwrap();
    let taker_journal = SwapJournal::open(&taker_journal_dir).unwrap();

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"live-e2e-maker-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"live-e2e-maker-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"live-e2e-maker-view")));
    let maker_xmr_dest = "5MakerClaimDestAddress1111111111111111111111111111111111111111111111111111111111111111111111111";

    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        xmr_lock_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats,
        xmr_amount_piconero,
        csv_refund_blocks: SAFE_CSV_BLOCKS,
        context: "mastercoin-swap:live-e2e:v1".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    };
    let live_backend = MakerLiveBackend {
        journal: Some(maker_journal.clone()),
        btc_rpc: Some(BitcoinRpcClient::new(btc_mock.addr.clone())),
        xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: Some(maker_xmr_dest.to_string()),
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };

    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live_backend).unwrap();
    let client = TakerSwapClient::new(server.bind_addr.clone())
        .with_operator_token(TEST_OPERATOR_TOKEN);

    let taker_dest_x = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"taker-dest"))).x_only_bytes();
    let taker_dest_addr = Address {
        network: Network::Regtest,
        kind: AddressKind::P2tr(taker_dest_x),
    };
    let taker_dest_spk = taker_dest_addr.script_pubkey();

    let params = LiveBtcXmrTakerParams {
        btc_rpc: BitcoinRpcClient::new(btc_mock.addr.clone()),
        xmr_rpc: MoneroWalletRpcClient::new(xmr_mock.addr.clone()),
        journal: taker_journal.clone(),
        btc_claim_dest_spk: taker_dest_spk.clone(),
        xmr_refund_dest_address: Some("5TakerRefundDest".to_string()),
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
        maker_refund_fee_sats: 500,
        poll_interval: Duration::from_millis(20),
        timeout: Duration::from_secs(10),
    };

    let outcome = client
        .execute_live_btc_xmr_swap(&params)
        .expect("live BTC <-> XMR swap must succeed end-to-end");

    assert!(outcome.maker_notified, "maker settle notification should succeed");
    assert_eq!(outcome.btc_amount_sats, btc_amount_sats);
    assert_eq!(outcome.xmr_amount_piconero, xmr_amount_piconero);
    assert_eq!(outcome.btc_funding_txid.len(), 64);
    assert_eq!(outcome.xmr_lock_txid.len(), 64);
    assert_eq!(outcome.btc_claim_txid.len(), 64);

    // Verify F2 safe funding order (Maker BTC funded BEFORE Taker XMR transfer)
    {
        let xmr = xmr_state.lock().unwrap();
        assert!(xmr.btc_funded_before_xmr, "BTC lock MUST be funded before XMR transfer");
        assert_eq!(xmr.swept_dests.len(), 1, "Maker must sweep 2-of-2 XMR lock once");
        assert_eq!(xmr.swept_dests[0], maker_xmr_dest);
    }
    // Verify BTC funding UTXO was spent on-chain by Taker's Taproot claim tx
    {
        let btc = btc_state.lock().unwrap();
        let entry = btc.utxos.get(&outcome.btc_funding_txid).expect("funding tx recorded");
        assert!(entry.2, "funding UTXO must be marked spent by claim tx");
        assert!(btc.claim_txs.contains_key(&outcome.btc_claim_txid));
    }

    // Verify crash-safe journals on BOTH sides persisted terminal state & scrubbed secrets
    let taker_rec = taker_journal.load(&outcome.swap_id).expect("taker journal record");
    assert_eq!(taker_rec.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        taker_rec.btc_claim_txid.as_deref(),
        Some(outcome.btc_claim_txid.as_str())
    );
    assert!(taker_rec.secrets.is_empty(), "taker secrets must be scrubbed after claim");

    let maker_rec = maker_journal.load(&outcome.swap_id).expect("maker journal record");
    assert_eq!(maker_rec.phase, SwapPhase::XmrSwept);
    assert!(maker_rec.xmr_sweep_txid.is_some());
    assert!(maker_rec.secrets.is_empty(), "maker secrets must be scrubbed after XMR sweep");

    // Verify claim_presig refuses destination overwrite after issuance (already settled -> 409)
    let other_dest_x = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"other-dest"))).x_only_bytes();
    let other_spk = Address {
        network: Network::Regtest,
        kind: AddressKind::P2tr(other_dest_x),
    }
    .script_pubkey();
    let err = client
        .request_claim_presig(&outcome.swap_id, &other_spk, 500)
        .expect_err("re-requesting claim_presig after settle must fail");
    assert!(err.to_string().contains("409"), "got: {err}");

    let _ = std::fs::remove_dir_all(&maker_journal_dir);
    let _ = std::fs::remove_dir_all(&taker_journal_dir);
}

#[test]
fn test_mastercoin_swap_cli_quote_live_taker_fail_closed_and_watchtower() {
    let btc_amount_sats = 100_000u64;
    let xmr_amount_piconero = 500_000_000_000u64;
    let (btc_mock, xmr_mock, _btc_state, xmr_state) =
        spawn_mock_btc_and_xmr(btc_amount_sats, 10, 6);

    let maker_journal_dir = unique_temp_dir("mc-cli-maker");
    let taker_journal_dir = unique_temp_dir("mc-cli-taker");
    let maker_journal = SwapJournal::open(&maker_journal_dir).unwrap();

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"cli-e2e-maker-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"cli-e2e-maker-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"cli-e2e-maker-view")));

    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        xmr_lock_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats,
        xmr_amount_piconero,
        csv_refund_blocks: SAFE_CSV_BLOCKS,
        context: "mastercoin-swap:cli-e2e:v1".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    };
    let live_backend = MakerLiveBackend {
        journal: Some(maker_journal),
        btc_rpc: Some(BitcoinRpcClient::new(btc_mock.addr.clone())),
        xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: Some("5CliMakerClaimDest".to_string()),
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live_backend).unwrap();

    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");

    // 1. `mastercoin-swap quote --maker <addr>`
    let q_out = Command::new(bin)
        .args(["quote", "--maker", &server.bind_addr])
        .output()
        .expect("run quote");
    assert!(
        q_out.status.success(),
        "quote failed: {}",
        String::from_utf8_lossy(&q_out.stderr)
    );
    let q_stdout = String::from_utf8_lossy(&q_out.stdout);
    assert!(q_stdout.contains(r#""asset_mode": "l1_btc""#), "got: {q_stdout}");
    assert!(q_stdout.contains(r#""btc_amount_sats": 100000"#), "got: {q_stdout}");
    assert!(q_stdout.contains(r#""protocol_fee_msc": 0"#), "got: {q_stdout}");

    // 2. Partial live flags MUST fail closed (never silently fall back to dry-run!)
    let partial_out = Command::new(bin)
        .args([
            "taker-swap",
            "--maker",
            &server.bind_addr,
            "--btc-rpc",
            &btc_mock.addr,
        ])
        .output()
        .expect("run partial taker-swap");
    assert!(
        !partial_out.status.success(),
        "partial live flags must fail closed"
    );
    let partial_err = String::from_utf8_lossy(&partial_out.stderr);
    assert!(
        partial_err.contains("--xmr-rpc"),
        "expected explicit missing --xmr-rpc error, got: {partial_err}"
    );

    // 3. Full live BTC <-> XMR swap via CLI
    let taker_dest_x = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"cli-taker-dest"))).x_only_bytes();
    let taker_dest_addr = Address {
        network: Network::Regtest,
        kind: AddressKind::P2tr(taker_dest_x),
    }
    .encode();

    let live_out = Command::new(bin)
        .args([
            "taker-swap",
            "--maker",
            &server.bind_addr,
            "--btc-rpc",
            &btc_mock.addr,
            "--xmr-rpc",
            &xmr_mock.addr,
            "--btc-claim-dest",
            &taker_dest_addr,
            "--journal-dir",
            taker_journal_dir.to_str().unwrap(),
            "--btc-min-confs",
            "1",
            "--xmr-min-confs",
            "10",
            "--poll-secs",
            "1",
            "--timeout-secs",
            "15",
            "--operator-token-env",
            "MASTERCOIN_SWAP_OPERATOR_TOKEN",
        ])
        .env("MASTERCOIN_SWAP_OPERATOR_TOKEN", TEST_OPERATOR_TOKEN)
        .output()
        .expect("run live taker-swap");
    assert!(
        live_out.status.success(),
        "live taker-swap CLI failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_stdout = String::from_utf8_lossy(&live_out.stdout);
    assert!(live_stdout.contains(r#""mode": "live""#), "got: {live_stdout}");
    assert!(live_stdout.contains(r#""status": "btc_claimed""#), "got: {live_stdout}");
    assert!(live_stdout.contains(r#""maker_notified": true"#), "got: {live_stdout}");
    assert_eq!(xmr_state.lock().unwrap().swept_dests.len(), 1);

    // 4. `list-swaps` shows persisted swap with no secrets
    let list_out = Command::new(bin)
        .args(["list-swaps", "--journal-dir", taker_journal_dir.to_str().unwrap()])
        .output()
        .expect("run list-swaps");
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains(r#""phase":"btc_claimed""#), "got: {list_stdout}");
    assert!(!list_stdout.contains("adaptor_secret"), "must never leak secrets");

    // 5. `watchtower --once` runs cleanly against maker journal (terminal swap skipped)
    let wt_out = Command::new(bin)
        .args([
            "watchtower",
            "--journal-dir",
            maker_journal_dir.to_str().unwrap(),
            "--btc-rpc",
            &btc_mock.addr,
            "--once",
        ])
        .output()
        .expect("run watchtower --once");
    assert!(
        wt_out.status.success(),
        "watchtower --once failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );
    let wt_stdout = String::from_utf8_lossy(&wt_out.stdout);
    assert!(wt_stdout.contains(r#""total_records":1"#), "got: {wt_stdout}");
    assert!(wt_stdout.contains(r#""terminal_skipped":1"#), "got: {wt_stdout}");

    let _ = std::fs::remove_dir_all(&maker_journal_dir);
    let _ = std::fs::remove_dir_all(&taker_journal_dir);
}

#[test]
fn test_fund_btc_refused_before_refund_presig_and_claim_presig_requires_xmr_rpc() {
    use mastercoin_swap::daemon::{compute_swap_id, verify_maker_share_conveyance};
    use mastercoin_swap::dleq::{
        generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
    };
    use mastercoin_swap::secp340::agg_internal_xonly;
    use mastercoin_swap::taproot_leg::{
        presign_refund_adaptor, BitcoinTaprootLeg, TaprootLockDescriptor,
    };

    let btc_amount_sats = 100_000u64;
    let xmr_amount_piconero = 500_000_000_000u64;
    let (btc_mock, _xmr_mock, btc_state, _xmr_state) =
        spawn_mock_btc_and_xmr(btc_amount_sats, 10, 6);

    let maker_journal_dir = unique_temp_dir("mc-adv-maker");
    let maker_journal = SwapJournal::open(&maker_journal_dir).unwrap();

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-maker-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-maker-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"adv-maker-view")));

    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        xmr_lock_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats,
        xmr_amount_piconero,
        csv_refund_blocks: SAFE_CSV_BLOCKS,
        context: "mastercoin-swap:adv-e2e:v1".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    };
    // Configure live btc_rpc WITHOUT xmr_rpc to test BOTH critical invariants:
    // 1. POST /swap/fund_btc MUST fail closed (409) before refund_presig is registered (0 BTC broadcast!).
    // 2. POST /swap/claim_presig MUST fail closed (503) when xmr_rpc is None.
    let live_backend = MakerLiveBackend {
        journal: Some(maker_journal),
        btc_rpc: Some(BitcoinRpcClient::new(btc_mock.addr.clone())),
        xmr_rpc: None,
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: None,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live_backend).unwrap();
    let client = TakerSwapClient::new(server.bind_addr.clone())
        .with_operator_token(TEST_OPERATOR_TOKEN);

    let quote = client.fetch_quote().unwrap();
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_p_secp, _p_ed, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let placeholder_sighash = sha256(b"adv-placeholder-sighash");
    let commitment = compute_swap_id(&t_secp, &t_ed, &placeholder_sighash);
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();

    let proposal = client
        .propose_swap(
            &commitment,
            &t_secp,
            &t_ed,
            &proof,
            &placeholder_sighash,
            &taker_refund_xonly,
        )
        .unwrap();

    // Attack 1a: Calling /swap/fund_btc right after /swap/propose MUST fail closed (409) with 0 BTC sent.
    let err_no_prep = client
        .request_btc_funding(&proposal.swap_id)
        .expect_err("fund_btc before refund_presig MUST be rejected");
    assert!(err_no_prep.to_string().contains("409"), "got: {err_no_prep}");
    assert_eq!(btc_state.lock().unwrap().send_count, 0);
    assert!(btc_state.lock().unwrap().utxos.is_empty());

    // Step 1: Prepare non-malleable SegWit funding tx WITHOUT broadcasting.
    let staged = client.prepare_btc_funding(&proposal.swap_id).unwrap();
    assert_eq!(btc_state.lock().unwrap().send_count, 0, "prepare MUST NOT broadcast BTC");
    assert!(btc_state.lock().unwrap().utxos.is_empty());

    // Attack 1b: Calling /swap/fund_btc after prepare but STILL before refund_presig MUST fail (409).
    let err_no_presig = client
        .request_btc_funding(&proposal.swap_id)
        .expect_err("fund_btc before refund_presig MUST be rejected even after prepare");
    assert!(err_no_presig.to_string().contains("409"), "got: {err_no_presig}");
    assert_eq!(btc_state.lock().unwrap().send_count, 0);

    // Step 2: Register valid dual-key refund adaptor pre-signature over staged (txid, vout).
    let t_pt = mul_g_ct(secret.to_secp_scalar());
    let agg_x = agg_internal_xonly(&quote.maker_internal_xonly, t_pt).unwrap();
    let desc = TaprootLockDescriptor::derive_dual_refund(
        quote.btc_network,
        agg_x,
        quote.maker_refund_xonly,
        taker_refund_xonly,
        quote.csv_refund_blocks,
    )
    .unwrap();
    let maker_refund_spk = Address {
        network: Network::Regtest,
        kind: AddressKind::P2tr(quote.maker_refund_xonly),
    }
    .script_pubkey();
    let leg = BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint: OutPoint::from_display_hex(&staged.txid, staged.vout).unwrap(),
        funding_amount_sats: quote.btc_amount_sats,
        funding_confirmations: 0,
        min_confs: 1,
        claim_dest_script_pubkey: maker_refund_spk.clone(),
        refund_dest_script_pubkey: maker_refund_spk.clone(),
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: proposal.presig.clone(),
        maker_refund_sk: None,
        agg_internal_claim: true,
    };
    let refund_sighash = leg.refund_sighash().unwrap();
    let verified_maker_share =
        verify_maker_share_conveyance(&proposal, quote.context.as_bytes()).unwrap();
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        verified_maker_share,
        &refund_sighash,
        &sha256(b"adv-refund-nonce"),
    )
    .unwrap();
    client
        .submit_refund_presig(&proposal.swap_id, &taker_refund_xonly, &refund_presig)
        .unwrap();

    // Now /swap/fund_btc succeeds and broadcasts the exact staged SegWit txid.
    let funded = client.request_btc_funding(&proposal.swap_id).unwrap();
    assert_eq!(funded.txid, staged.txid);
    assert_eq!(btc_state.lock().unwrap().send_count, 1);

    // Attack 2: Register a bogus xmr_lock_txid and call /swap/claim_presig when xmr_rpc is None.
    // Maker MUST fail closed with 503 Service Unavailable!
    let fake_xmr_txid = hex::encode(&sha256(b"fake-xmr-txid"));
    client
        .notify_funding(&proposal.swap_id, None, Some((&fake_xmr_txid, Some(1_500_000))))
        .unwrap();
    let claim_err = client
        .request_claim_presig(&proposal.swap_id, &maker_refund_spk, 500)
        .expect_err("claim_presig MUST fail closed when xmr_rpc is None");
    assert!(
        claim_err.to_string().contains("503"),
        "expected 503 Service Unavailable, got: {claim_err}"
    );

    let _ = std::fs::remove_dir_all(&maker_journal_dir);
}

