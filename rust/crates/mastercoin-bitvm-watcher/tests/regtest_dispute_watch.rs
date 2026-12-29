//! Live regtest proof: the watcher observes a confirmed Assert and broadcasts
//! Disprove for a false ADD claim. Ignored unless a local node is provided.
//! Running this test without that node fails. It does not skip.

use std::process::Command;

use mastercoin_bitvm::{
    build_assert_tx, build_payout_tx, open_claim, script::p2wsh_spk, AddClaim, LamportSecret,
    RoleKeys, VaultGraph, FEE_SATS, T_CHALLENGE, VAULT_VALUE_SATS,
};
use mastercoin_bitvm_watcher::{ChallengeOutcome, DisputeSliceWatcher};
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

fn cli_bin() -> String {
    for key in ["OMNICORE_CLI", "BITCOIN_CLI"] {
        if let Ok(p) = std::env::var(key) {
            return p;
        }
    }
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for candidate in [
        repo.join("src/omnicore-cli"),
        repo.join("src/bitcoin-cli"),
        std::path::PathBuf::from("/tmp/bitcoin-core/bitcoin-24.1/bin/bitcoin-cli"),
    ] {
        if candidate.exists() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    repo.join("src/omnicore-cli").to_string_lossy().into_owned()
}

fn datadir() -> String {
    std::env::var("BITCOIN_DATADIR").unwrap_or_else(|_| "/tmp/bitvm-watcher-regtest".into())
}

fn rpc_port() -> String {
    std::env::var("BITCOIN_RPCPORT").unwrap_or_else(|_| "18443".into())
}

fn rpc_user() -> String {
    std::env::var("BITCOIN_RPCUSER").unwrap_or_else(|_| "bitvmwatcher".into())
}

fn rpc_pass() -> String {
    std::env::var("BITCOIN_RPCPASSWORD").unwrap_or_else(|_| "bitvmwatcher".into())
}

fn cli(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(cli_bin());
    cmd.arg("-regtest")
        .arg(format!("-datadir={}", datadir()))
        .arg(format!("-rpcport={}", rpc_port()))
        .arg(format!("-rpcuser={}", rpc_user()))
        .arg(format!("-rpcpassword={}", rpc_pass()));
    cmd.args(args);
    let out = cmd.output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "cli {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn require_node() {
    let info = cli(&["getblockchaininfo"]).unwrap_or_else(|e| {
        panic!("regtest node is required for this ignored test: {e}");
    });
    assert!(
        info.contains("\"chain\": \"regtest\"") || info.contains("\"chain\":\"regtest\""),
        "node is not regtest: {info}"
    );
}

fn ensure_wallet_and_funds() {
    let _ = cli(&["createwallet", "bitvmwatcher"]);
    let _ = cli(&["loadwallet", "bitvmwatcher"]);
    let height: u64 = cli(&["getblockcount"]).unwrap().parse().unwrap();
    if height < 110 {
        let addr = cli(&["-rpcwallet=bitvmwatcher", "getnewaddress"]).unwrap();
        cli(&[
            "-rpcwallet=bitvmwatcher",
            "generatetoaddress",
            &(110 - height).to_string(),
            &addr,
        ])
        .unwrap();
    }
}

fn p2wsh_addr(script: &[u8]) -> String {
    Address {
        network: Network::Regtest,
        kind: AddressKind::P2wsh(sha256(script)),
    }
    .encode()
}

fn find_vout(raw_json: &str, spk_hex: &str) -> u32 {
    let needle = format!("\"hex\": \"{spk_hex}\"");
    let alt = format!("\"hex\":\"{spk_hex}\"");
    let pos = raw_json
        .find(&needle)
        .or_else(|| raw_json.find(&alt))
        .expect("vault output");
    let before = &raw_json[..pos];
    let npos = before.rfind("\"n\":").expect("vout index");
    before[npos + 4..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

fn mine(n: u32) {
    let addr = cli(&["-rpcwallet=bitvmwatcher", "getnewaddress"]).unwrap();
    cli(&[
        "-rpcwallet=bitvmwatcher",
        "generatetoaddress",
        &n.to_string(),
        &addr,
    ])
    .unwrap();
}

fn send(tx_hex: &str) -> String {
    cli(&["sendrawtransaction", tx_hex]).expect("sendrawtransaction")
}

fn fund_vault(script: &[u8]) -> (OutPoint, u64, u64) {
    let addr = p2wsh_addr(script);
    let txid_hex =
        cli(&["-rpcwallet=bitvmwatcher", "sendtoaddress", &addr, "0.001"]).expect("fund vault");
    mine(1);
    let height: u64 = cli(&["getblockcount"]).unwrap().parse().unwrap();
    let raw = cli(&["getrawtransaction", &txid_hex, "true"]).unwrap();
    let vout = find_vout(&raw, &hex::encode(&p2wsh_spk(script)));
    let mut txid = hex::decode(&txid_hex).unwrap();
    txid.reverse();
    let mut id = [0u8; 32];
    id.copy_from_slice(&txid);
    (OutPoint { txid: id, vout }, VAULT_VALUE_SATS, height)
}

fn prepare(keys: &RoleKeys, secret: &LamportSecret) -> (VaultGraph, u64) {
    let claim_pk = secret.public_key();
    let vault_script = mastercoin_bitvm::script::vault_script(
        &keys.operator.compressed_pubkey(),
        keys.setup.pubkeys(),
        &keys.recovery.compressed_pubkey(),
        mastercoin_bitvm::T_RECOVER,
        &claim_pk,
    )
    .unwrap();
    let (vault, value, height) = fund_vault(&vault_script);
    let graph = VaultGraph::presign(keys, claim_pk, vault, value).unwrap();
    (graph, height)
}

fn watcher_for(keys: RoleKeys, graph: VaultGraph, scan_from: u64) -> DisputeSliceWatcher {
    let url = format!("http://127.0.0.1:{}", rpc_port());
    DisputeSliceWatcher::connect(
        Network::Regtest,
        &url,
        &rpc_user(),
        &rpc_pass(),
        keys,
        graph,
        scan_from,
    )
    .expect("connect watcher")
}

#[test]
#[ignore = "requires a local regtest node"]
fn mempool_assert_is_not_treated_as_confirmed_observation() {
    require_node();
    ensure_wallet_and_funds();
    let keys = RoleKeys::from_seeds(Network::Regtest).unwrap();
    let secret = LamportSecret::from_seed(&[0x44; 32]);
    let (graph, height) = prepare(&keys, &secret);
    let open = open_claim(&secret, &AddClaim::honest(5, 6)).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, &open).unwrap();
    send(&hex::encode(&assert_tx.serialize()));
    let watcher = watcher_for(keys_clone(&keys), graph, height);
    let observed = watcher
        .observe_assertion()
        .expect("unconfirmed mempool Assert must not error");
    assert!(
        observed.is_none(),
        "mempool-only Assert must not count as an on-chain observation"
    );
    mine(1);
}

#[test]
#[ignore = "requires a local regtest node"]
fn watcher_observes_false_assert_and_broadcasts_disprove() {
    require_node();
    ensure_wallet_and_funds();
    let keys = RoleKeys::from_seeds(Network::Regtest).unwrap();
    let secret = LamportSecret::from_seed(&[0x44; 32]);

    let (honest_graph, honest_height) = prepare(&keys, &secret);
    let honest_open = open_claim(&secret, &AddClaim::honest(5, 6)).unwrap();
    let honest_assert = build_assert_tx(&keys, &honest_graph, &honest_open).unwrap();
    send(&hex::encode(&honest_assert.serialize()));
    mine(1);
    let honest_watcher = watcher_for(keys_clone(&keys), honest_graph.clone(), honest_height);
    match honest_watcher.challenge_false_claim().unwrap() {
        ChallengeOutcome::HonestClaim { assertion } => {
            assert!(assertion.honest_add);
            assert_eq!(assertion.claim.a, 5);
            assert_eq!(assertion.claim.b, 6);
            assert_eq!(assertion.claim.c, 11);
        }
        other => panic!("honest assert must not be disproved: {other:?}"),
    }
    let honest_out = OutPoint {
        txid: honest_assert.txid_bytes(),
        vout: 0,
    };
    let payout = build_payout_tx(
        &keys,
        &honest_graph,
        honest_out,
        VAULT_VALUE_SATS - FEE_SATS,
    )
    .unwrap();
    mine(T_CHALLENGE);
    send(&hex::encode(&payout.serialize()));
    mine(1);

    let (cheat_graph, cheat_height) = prepare(&keys, &secret);
    let cheat = AddClaim {
        property_id: 1,
        a: 5,
        b: 6,
        c: 20,
    };
    let cheat_open = open_claim(&secret, &cheat).unwrap();
    let cheat_assert = build_assert_tx(&keys, &cheat_graph, &cheat_open).unwrap();
    send(&hex::encode(&cheat_assert.serialize()));
    mine(1);

    let cheat_watcher = watcher_for(keys_clone(&keys), cheat_graph.clone(), cheat_height);
    let observed = cheat_watcher
        .observe_assertion()
        .unwrap()
        .expect("false assert must be observed on chain");
    assert!(!observed.honest_add);
    assert_eq!(observed.claim.c, 20);
    assert_eq!(observed.assert_txid, cheat_assert.txid_bytes());

    match cheat_watcher.challenge_false_claim().unwrap() {
        ChallengeOutcome::Disproved {
            assertion,
            disprove_txid,
            disprove_hex,
        } => {
            assert_eq!(assertion.claim.c, 20);
            assert!(!disprove_hex.is_empty());
            mine(1);
            let disprove_txid_hex = {
                let mut d = disprove_txid;
                d.reverse();
                hex::encode(&d)
            };
            let raw =
                cli(&["getrawtransaction", &disprove_txid_hex, "true"]).unwrap_or_else(|_| {
                    // Without -txindex, fall back to the confirming block.
                    let hash = cli(&["getbestblockhash"]).expect("best block");
                    let block = cli(&["getblock", &hash, "1"]).expect("best block json");
                    assert!(
                        block.contains(&disprove_txid_hex),
                        "disprove txid missing from tip block"
                    );
                    block
                });
            if raw.contains("confirmations") {
                assert!(
                    raw.contains("\"confirmations\": 1")
                        || raw.contains("\"confirmations\":1")
                        || raw.contains("\"confirmations\": 2")
                        || raw.contains("\"confirmations\":2"),
                    "disprove not confirmed: {raw}"
                );
            }
            let spent = cli(&[
                "gettxout",
                &{
                    let mut d = cheat_assert.txid_bytes();
                    d.reverse();
                    hex::encode(&d)
                },
                "0",
            ])
            .unwrap();
            assert!(
                spent.is_empty() || spent == "null",
                "assert output must be spent by disprove, gettxout={spent}"
            );
        }
        other => panic!("false assert must be disproved: {other:?}"),
    }

    match cheat_watcher.challenge_false_claim().unwrap() {
        ChallengeOutcome::AlreadySpent { .. } => {}
        other => panic!("second challenge must see the spent assert output: {other:?}"),
    }
}

fn keys_clone(keys: &RoleKeys) -> RoleKeys {
    RoleKeys {
        operator: keys.operator.clone(),
        setup: mastercoin_bitvm::SetupCommittee::ephemeral(Network::Regtest).unwrap(),
        recovery: keys.recovery.clone(),
    }
}
