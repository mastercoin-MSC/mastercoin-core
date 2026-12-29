//! Live Bitcoin Core regtest proof. Ignored unless explicitly run.
//! Running this test without a local node fails. It does not skip.

use std::process::Command;

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_operator_bypass_tx, build_payout_tx, build_recover_tx,
    chain_input, evaluate_chain, first_false_step, verify_p2wsh_spend, MscClaim, RoleKeys,
    VaultGraph, FEE_SATS, T_CHALLENGE, T_RECOVER,
};
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

fn cli_bin() -> String {
    if let Ok(p) = std::env::var("BITCOIN_CLI") {
        return p;
    }
    "/tmp/bitcoin-core/bitcoin-24.1/bin/bitcoin-cli".into()
}

fn datadir() -> String {
    std::env::var("BITCOIN_DATADIR").unwrap_or_else(|_| "/tmp/bitvm-regtest".into())
}

fn cli(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(cli_bin());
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

fn require_node() {
    cli(&["getblockchaininfo"]).unwrap_or_else(|e| {
        panic!("regtest bitcoind is required for this ignored test: {e}");
    });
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
    let txid_hex = cli(&["-rpcwallet=bitvm", "sendtoaddress", &addr, "0.001"]).expect("fund vault");
    mine(1);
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

fn reject_reason(tx_hex: &str) -> String {
    let raw = cli(&["testmempoolaccept", &format!("[\"{tx_hex}\"]")]).expect("testmempoolaccept");
    assert!(
        raw.contains("\"allowed\": false") || raw.contains("\"allowed\":false"),
        "expected rejection, got {raw}"
    );
    raw
}

fn mine(n: u32) {
    let addr = cli(&["-rpcwallet=bitvm", "getnewaddress"]).unwrap();
    cli(&["-rpcwallet=bitvm", "generatetoaddress", &n.to_string(), &addr]).unwrap();
}

fn claim() -> MscClaim {
    MscClaim {
        property_id: 1,
        amount: 50_000_000,
        pegout_txid: [0xab; 32],
        destination_spk_hash: [0xcd; 32],
    }
}

fn assert_graph(keys: &RoleKeys, graph: &VaultGraph) -> (OutPoint, u64) {
    let (vault, value) = fund_vault(&graph.vault_script);
    let assert_tx = build_assert_tx(keys, graph, vault, value).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, value, &graph.vault_spk).unwrap();
    send(&hex::encode(&assert_tx.serialize())).expect("assert accepted");
    mine(1);
    (
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value - FEE_SATS,
    )
}

#[test]
#[ignore = "requires a local regtest bitcoind"]
fn regtest_branch_table_and_qa_attacks() {
    require_node();
    let keys = RoleKeys::from_seeds(Network::Regtest).unwrap();

    // Vault recovery timeout.
    let honest = VaultGraph::honest(&keys, &claim()).unwrap();
    let (vault, value) = fund_vault(&honest.vault_script);
    let mut recover = build_recover_tx(&keys, &honest, vault.clone(), value).unwrap();
    recover.inputs[0].sequence = 1;
    let reason = reject_reason(&hex::encode(&recover.serialize()));
    assert!(
        reason.contains("non-BIP68-final") || reason.contains("Locktime requirement not satisfied"),
        "{reason}"
    );
    mine(T_RECOVER);
    let recover = build_recover_tx(&keys, &honest, vault, value).unwrap();
    send(&hex::encode(&recover.serialize())).expect("recovery after CSV");
    mine(1);

    // Operator cannot bypass Assert.
    let (vault, value) = fund_vault(&honest.vault_script);
    let bypass = build_operator_bypass_tx(&keys, &honest, vault, value).unwrap();
    let reason = reject_reason(&hex::encode(&bypass.serialize()));
    assert!(
        reason.contains("Script")
            || reason.contains("mandatory-script-verify-flag-failed")
            || reason.contains("non-mandatory-script-verify-flag"),
        "{reason}"
    );

    // Honest assert, early payout rejected, later payout accepted.
    let (assert_out, v1) = assert_graph(&keys, &honest);
    let payout = build_payout_tx(&keys, &honest, assert_out.clone(), v1).unwrap();
    let reason = reject_reason(&hex::encode(&payout.serialize()));
    assert!(reason.contains("non-BIP68-final"), "{reason}");

    // Honest claim cannot be disproved at any step.
    for index in 0..mastercoin_bitvm::CHAIN_LEN {
        let disprove = build_disprove_tx(
            &keys,
            &honest,
            assert_out.clone(),
            v1,
            honest.states[index],
            honest.states[index + 1],
            index as u32,
        )
        .unwrap();
        let reason = reject_reason(&hex::encode(&disprove.serialize()));
        assert!(
            reason.contains("Script")
            || reason.contains("mandatory-script-verify-flag-failed")
            || reason.contains("non-mandatory-script-verify-flag"),
            "index {index}: {reason}"
        );
    }
    // Unbound fake state cannot disprove the honest claim.
    let mut fake = honest.states[0];
    fake[0] ^= 1;
    let unbound = build_disprove_tx(&keys, &honest, assert_out.clone(), v1, fake, honest.states[1], 0)
        .unwrap();
    let reason = reject_reason(&hex::encode(&unbound.serialize()));
    assert!(
        reason.contains("Script")
            || reason.contains("mandatory-script-verify-flag-failed")
            || reason.contains("non-mandatory-script-verify-flag"),
        "{reason}"
    );

    mine(T_CHALLENGE);
    send(&hex::encode(&payout.serialize())).expect("honest payout after CSV");
    mine(1);

    // False claim: payout rejected even after the delay; disprove accepted.
    let mut states = evaluate_chain(chain_input(&claim()));
    states[2][0] ^= 1;
    let bad = VaultGraph::build(&keys, &claim(), states).unwrap();
    let (bad_out, vbad) = assert_graph(&keys, &bad);
    mine(T_CHALLENGE);
    let bad_payout = build_payout_tx(&keys, &bad, bad_out.clone(), vbad).unwrap();
    let reason = reject_reason(&hex::encode(&bad_payout.serialize()));
    assert!(
        reason.contains("Script")
            || reason.contains("mandatory-script-verify-flag-failed")
            || reason.contains("non-mandatory-script-verify-flag"),
        "{reason}"
    );
    let idx = first_false_step(&states).unwrap();
    let disprove = build_disprove_tx(
        &keys,
        &bad,
        bad_out,
        vbad,
        states[idx],
        states[idx + 1],
        idx as u32,
    )
    .unwrap();
    send(&hex::encode(&disprove.serialize())).expect("false claim disproved");
    mine(1);
}
