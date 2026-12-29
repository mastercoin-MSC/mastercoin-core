//! Live Bitcoin Core regtest proof. Skips only when no local node is configured.

use std::process::Command;

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_payout_tx, chain_input, evaluate_chain,
    first_false_step, require_local_rpc, verify_p2wsh_spend, MscClaim, RoleKeys, VaultGraph,
    FEE_SATS, T_CHALLENGE, VAULT_VALUE_SATS,
};
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

fn cli_bin() -> Option<String> {
    if let Ok(p) = std::env::var("BITCOIN_CLI") {
        return Some(p);
    }
    let candidate = "/tmp/bitcoin-core/bitcoin-24.1/bin/bitcoin-cli";
    if std::path::Path::new(candidate).exists() {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn datadir() -> String {
    std::env::var("BITCOIN_DATADIR").unwrap_or_else(|_| "/tmp/bitvm-regtest".into())
}

fn cli(args: &[&str]) -> Result<String, String> {
    let bin = cli_bin().ok_or("bitcoin-cli not found")?;
    let mut cmd = Command::new(bin);
    cmd.arg("-regtest").arg(format!("-datadir={}", datadir()));
    cmd.args(args);
    let out = cmd.output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "bitcoin-cli {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn node_ready() -> bool {
    require_local_rpc("http://127.0.0.1:18443").is_ok()
        && cli(&["getblockchaininfo"]).is_ok()
}

fn p2wsh_addr(script: &[u8]) -> String {
    Address {
        network: Network::Regtest,
        kind: AddressKind::P2wsh(sha256(script)),
    }
    .encode()
}

fn fund_vault(script: &[u8]) -> (OutPoint, u64) {
    let addr = p2wsh_addr(script);
    let txid_hex = cli(&[
        "-rpcwallet=bitvm",
        "sendtoaddress",
        &addr,
        "0.001",
    ])
    .expect("fund vault");
    cli(&["-rpcwallet=bitvm", "generatetoaddress", "1", &cli(&["-rpcwallet=bitvm", "getnewaddress"]).unwrap()]).unwrap();
    let raw = cli(&["getrawtransaction", &txid_hex, "true"]).unwrap();
    let vout = find_vout(&raw, &hex::encode(&mastercoin_bitvm::script::p2wsh_spk(script)));
    let mut txid = hex::decode(&txid_hex).unwrap();
    txid.reverse();
    let mut id = [0u8; 32];
    id.copy_from_slice(&txid);
    (OutPoint { txid: id, vout }, 100_000)
}

fn find_vout(raw_json: &str, spk_hex: &str) -> u32 {
    let needle = format!("\"hex\": \"{spk_hex}\"");
    let pos = raw_json.find(&needle).expect("vault output");
    let before = &raw_json[..pos];
    let npos = before.rfind("\"n\": ").expect("vout index");
    before[npos + 5..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

fn send(tx_hex: &str) -> Result<String, String> {
    cli(&["sendrawtransaction", tx_hex])
}

fn mine(n: u32) {
    let addr = cli(&["-rpcwallet=bitvm", "getnewaddress"]).unwrap();
    cli(&[
        "-rpcwallet=bitvm",
        "generatetoaddress",
        &n.to_string(),
        &addr,
    ])
    .unwrap();
}

fn claim() -> MscClaim {
    MscClaim {
        property_id: 1,
        amount: 50_000_000,
        pegout_txid: [0xab; 32],
        destination_spk_hash: [0xcd; 32],
    }
}

#[test]
fn regtest_honest_payout_and_false_claim_disprove() {
    if !node_ready() {
        eprintln!("skipping regtest e2e: local bitcoind is not running");
        return;
    }
    let keys = RoleKeys::from_seeds(Network::Regtest).unwrap();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let (vault, value) = fund_vault(&graph.vault_script);
    assert_eq!(value, VAULT_VALUE_SATS);

    let assert_tx = build_assert_tx(&keys, &graph, vault, value).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, value, &graph.vault_spk).unwrap();
    send(&hex::encode(&assert_tx.serialize())).expect("assert accepted");
    mine(1);

    let assert_out = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let v1 = value - FEE_SATS;
    let payout = build_payout_tx(&keys, &graph, assert_out.clone(), v1, false).unwrap();
    let early = send(&hex::encode(&payout.serialize()));
    assert!(early.is_err(), "payout must fail before CSV: {early:?}");

    mine(T_CHALLENGE);
    send(&hex::encode(&payout.serialize())).expect("honest payout after CSV");
    mine(1);

    let mut states = evaluate_chain(chain_input(&claim()));
    states[2][0] ^= 1;
    let bad = VaultGraph::build(&keys, &claim(), states).unwrap();
    let (vault2, value2) = fund_vault(&bad.vault_script);
    let assert2 = build_assert_tx(&keys, &bad, vault2, value2).unwrap();
    send(&hex::encode(&assert2.serialize())).expect("false assert accepted");
    mine(1);
    let idx = first_false_step(&states).unwrap();
    let disprove = build_disprove_tx(
        &keys,
        &bad,
        OutPoint {
            txid: assert2.txid_bytes(),
            vout: 0,
        },
        value2 - FEE_SATS,
        false,
        states[idx],
        states[idx + 1],
        idx as u32,
    )
    .unwrap();
    verify_p2wsh_spend(&disprove, 0, value2 - FEE_SATS, &bad.assert_spk).unwrap();
    send(&hex::encode(&disprove.serialize())).expect("disprove accepted by bitcoind");
    mine(1);
    let got = cli(&[
        "gettxout",
        &disprove.txid_hex(),
        "0",
    ])
    .unwrap();
    assert!(got.contains("\"value\""), "recovery output missing: {got}");
}
