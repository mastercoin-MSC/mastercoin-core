//! Live regtest proof for flush peg-out settlement.
//! Ignored unless `OMNICORED` points at a built node, or `src/omnicored` exists
//! and `REQUIRE_N4_REGTEST=1`.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_shielded::l1_bridge::{
    InFlightPegout, L1BridgeWatcher, OmniRpcClient, PendingPegout,
};

const USER: &str = "n4user";
const PASS: &str = "n4-regtest-pass";

fn omnicored() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("OMNICORED") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../src/omnicored");
    candidate.is_file().then_some(candidate)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Node {
    child: Child,
    rpc: OmniRpcClient,
    datadir: PathBuf,
}

impl Node {
    fn call(&self, method: &str, params: &str) -> String {
        self.rpc
            .call_raw(method, params)
            .unwrap_or_else(|e| panic!("{method} {params}: {e}"))
    }
    fn result_str(&self, method: &str, params: &str) -> String {
        let resp = self.call(method, params);
        let key = "\"result\"";
        let idx = resp.find(key).expect("result");
        let rest = resp[idx + key.len()..].trim_start().trim_start_matches(':').trim_start();
        if let Some(inner) = rest.strip_prefix('"') {
            inner[..inner.find('"').unwrap()].to_string()
        } else {
            rest.trim_end_matches('}')
                .trim()
                .trim_end_matches(',')
                .to_string()
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.datadir);
    }
}

fn start_node(bin: &PathBuf) -> Node {
    let port = free_port();
    let datadir = std::env::temp_dir().join(format!("n4-regtest-{}-{port}", std::process::id()));
    let _ = fs::remove_dir_all(&datadir);
    fs::create_dir_all(&datadir).unwrap();
    let child = Command::new(bin)
        .args([
            "-regtest",
            &format!("-datadir={}", datadir.display()),
            &format!("-rpcport={port}"),
            &format!("-rpcuser={USER}"),
            &format!("-rpcpassword={PASS}"),
            "-fallbackfee=0.0002",
            "-txindex=1",
            "-listen=0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start omnicored");
    let mut rpc = OmniRpcClient::new(format!("127.0.0.1:{port}"));
    rpc.basic_auth = Some((USER.to_string(), PASS.to_string()));
    rpc.timeout_secs = 30;
    let start = Instant::now();
    loop {
        if rpc.call_raw("getblockcount", "[]").is_ok() {
            break;
        }
        if start.elapsed() > Duration::from_secs(30) {
            panic!("omnicored did not become ready");
        }
        thread::sleep(Duration::from_millis(200));
    }
    Node { child, rpc, datadir }
}

fn pending(asset: u32, amount: u64, exit: &str) -> PendingPegout {
    PendingPegout {
        asset_id: asset,
        amount_atomic: amount,
        exit_address: exit.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    }
}

#[test]
#[ignore]
fn n4_regtest_btc_omni_flush_confirm_and_conflict() {
    let Some(bin) = omnicored() else {
        panic!("omnicored binary missing");
    };
    let node = start_node(&bin);
    node.call("createwallet", r#"["n4"]"#);
    let mine_addr = node.result_str("getnewaddress", r#"["mine","legacy"]"#);
    let peg = node.result_str("getnewaddress", r#"["peg","legacy"]"#);
    let exit = node.result_str("getnewaddress", r#"["exit","legacy"]"#);
    node.call("generatetoaddress", &format!(r#"[101,"{mine_addr}"]"#));
    node.call("sendtoaddress", &format!(r#"["{peg}",5]"#));
    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));

    let state = node.datadir.join("bridge-state.json");
    let mut watcher = L1BridgeWatcher::new(
        {
            let mut rpc = OmniRpcClient::new(node.rpc.endpoint.clone());
            rpc.basic_auth = node.rpc.basic_auth.clone();
            rpc.timeout_secs = 30;
            rpc
        },
        "127.0.0.1:1",
        "00",
        peg.clone(),
        &[0, 1],
        1,
    )
    .with_state_file(&state)
    .unwrap();
    watcher.require_threshold_for_btc_pegouts = false;

    watcher.queue_pegout(pending(0, 100_000, &exit)).unwrap();
    watcher.flush_pegouts_for_epoch(0).expect("btc flush");
    assert!(
        watcher.in_flight_pegout.is_none(),
        "live BTC payout should settle"
    );
    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));

    // Issue a fixed property to the peg address, then peg out 1.0 of it.
    node.call("sendtoaddress", &format!(r#"["{peg}",2]"#));
    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));
    let issue = node.call(
        "omni_sendissuancefixed",
        &format!(r#"["{peg}",2,1,0,"N4","N4","N4","","","100"]"#),
    );
    assert!(issue.contains("result"), "{issue}");
    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));
    let props = node.call("omni_listproperties", "[]");
    let prop = props
        .split("\"propertyid\":")
        .skip(1)
        .filter_map(|s| {
            s.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|n| n.parse::<u32>().ok())
        })
        .max()
        .expect("issued property");
    assert!(prop > 2, "expected a newly issued property, got {prop} from {props}");

    watcher.allowed_assets.insert(prop);
    watcher
        .queue_pegout(pending(prop, 100_000_000, &exit))
        .unwrap();
    let (sent, _) = watcher.flush_pegouts_for_epoch(0).expect("omni broadcast");
    assert!(sent.is_empty(), "unconfirmed Omni payout stays pending");
    assert!(watcher.in_flight_pegout.is_some());
    let omni_txid = watcher.in_flight_pegout.as_ref().unwrap().txid.clone();
    let raw = node.call("omni_gettransaction", &format!(r#"["{omni_txid}"]"#));
    assert!(raw.contains("\"confirmations\":0") || raw.contains("\"confirmations\": 0"), "{raw}");
    assert!(!raw.contains("\"valid\""), "unconfirmed Omni omits valid: {raw}");

    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));
    watcher
        .flush_pegouts_for_epoch(0)
        .expect("confirmed Omni settles");
    assert!(watcher.in_flight_pegout.is_none());
    let confirmed = node.call("omni_gettransaction", &format!(r#"["{omni_txid}"]"#));
    assert!(confirmed.contains("\"valid\":true") || confirmed.contains("\"valid\": true"), "{confirmed}");

    // Conflict a confirmed BTC payout by invalidating its block and spending the same inputs.
    watcher.queue_pegout(pending(0, 80_000, &exit)).unwrap();
    watcher.flush_pegouts_for_epoch(0).expect("second btc");
    let mempool = node.call("getrawmempool", "[]");
    let btc_txid = mempool
        .split('"')
        .find(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("payout in mempool")
        .to_string();
    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));
    let block_hash = node.result_str("getbestblockhash", "[]");
    let decoded = node.call("getrawtransaction", &format!(r#"["{btc_txid}",true]"#));
    let vin = decoded.split("\"vin\":").nth(1).expect("vin");
    let prev = vin
        .split("\"txid\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let vout = vin
        .split("\"vout\":")
        .nth(1)
        .unwrap()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>();
    node.call("invalidateblock", &format!(r#"["{block_hash}"]"#));
    let prev_tx = node.call("getrawtransaction", &format!(r#"["{prev}",true]"#));
    let value = prev_tx
        .split("\"value\":")
        .nth(vout.parse::<usize>().unwrap() + 1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .trim();
    let conflict_amount = value.parse::<f64>().unwrap() - 0.0001;
    let conflict_raw = node.result_str(
        "createrawtransaction",
        &format!(r#"[[{{"txid":"{prev}","vout":{vout}}}],{{"{exit}":{conflict_amount:.8}}}]"#),
    );
    let signed = node.call("signrawtransactionwithwallet", &format!(r#"["{conflict_raw}"]"#));
    let hex = signed
        .split("\"hex\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    node.call("sendrawtransaction", &format!(r#"["{hex}"]"#));
    node.call("generatetoaddress", &format!(r#"[1,"{mine_addr}"]"#));
    let wallet_tx = node.call("gettransaction", &format!(r#"["{btc_txid}"]"#));
    assert!(
        wallet_tx.contains("\"confirmations\":-1") || wallet_tx.contains("\"confirmations\": -1"),
        "expected conflicted payout, got {wallet_tx}"
    );

    let raw_hex = node.result_str("getrawtransaction", &format!(r#"["{btc_txid}"]"#));
    watcher.pending_pegouts.clear();
    watcher.in_flight_pegout = Some(InFlightPegout {
        pegout: pending(0, 80_000, &exit),
        txid: btc_txid,
        raw_tx_hex: raw_hex,
    });
    watcher.save_state().unwrap();
    let err = watcher
        .flush_pegouts_for_epoch(0)
        .expect_err("conflicted payout must halt");
    assert!(
        err.contains("conflict") || err.contains("operator review"),
        "{err}"
    );
    assert!(watcher.in_flight_pegout.is_some());
}
