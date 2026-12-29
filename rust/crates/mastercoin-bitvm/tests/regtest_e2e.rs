//! Live Bitcoin Core regtest proof. Ignored unless explicitly run.
//! Running this test without a local node fails. It does not skip.

use std::process::Command;

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_operator_bypass_tx, build_payout_tx,
    build_recover_tx, open_claim, verify_p2wsh_spend, AddClaim, BoundOperands, LamportSecret,
    RoleKeys, VaultGraph, FEE_SATS, T_CHALLENGE, T_RECOVER,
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
    let vout = find_vout(
        &raw,
        &hex::encode(&mastercoin_bitvm::script::p2wsh_spk(script)),
    );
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
    let accept = cli(&["testmempoolaccept", &format!("[\"{tx_hex}\"]")])?;
    if !(accept.contains("\"allowed\": true") || accept.contains("\"allowed\":true")) {
        return Err(format!("mempool rejected standard tx: {accept}"));
    }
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
    cli(&[
        "-rpcwallet=bitvm",
        "generatetoaddress",
        &n.to_string(),
        &addr,
    ])
    .unwrap();
}

fn script_reject(reason: &str) -> bool {
    reason.contains("Script")
        || reason.contains("mandatory-script-verify-flag-failed")
        || reason.contains("non-mandatory-script-verify-flag")
}

fn operands() -> BoundOperands {
    BoundOperands::new(5, 6).unwrap()
}

fn prepare(keys: &RoleKeys, secret: &LamportSecret) -> (VaultGraph, OutPoint, u64) {
    let claim_pk = secret.public_key();
    let vault_script = mastercoin_bitvm::script::vault_script(
        &keys.operator.compressed_pubkey(),
        keys.setup.pubkeys(),
        &keys.recovery.compressed_pubkey(),
        T_RECOVER,
        &claim_pk,
        operands(),
    )
    .unwrap();
    let (vault, value) = fund_vault(&vault_script);
    let graph = VaultGraph::presign(keys, claim_pk, operands(), vault.clone(), value).unwrap();
    (graph, vault, value)
}

fn assert_claim(
    keys: &RoleKeys,
    graph: &VaultGraph,
    openings: &mastercoin_bitvm::LamportSignature,
) -> (OutPoint, u64) {
    let assert_tx = build_assert_tx(keys, graph, openings).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, graph.vault_value, &graph.vault_spk).unwrap();
    send(&hex::encode(&assert_tx.serialize())).expect("assert accepted");
    mine(1);
    (
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        graph.vault_value - FEE_SATS,
    )
}

#[test]
#[ignore = "requires a local regtest bitcoind"]
fn regtest_branch_table_and_optimistic_dispute() {
    require_node();
    let keys = RoleKeys::from_seeds(Network::Regtest).unwrap();
    let secret = LamportSecret::from_seed(&[0x44; 32]);

    let (recover_graph, vault, value) = prepare(&keys, &secret);
    let mut recover = build_recover_tx(&keys, &recover_graph, vault.clone(), value).unwrap();
    recover.inputs[0].sequence = 1;
    let reason = reject_reason(&hex::encode(&recover.serialize()));
    assert!(
        reason.contains("non-BIP68-final") || reason.contains("Locktime requirement not satisfied"),
        "{reason}"
    );
    mine(T_RECOVER);
    let recover = build_recover_tx(&keys, &recover_graph, vault, value).unwrap();
    send(&hex::encode(&recover.serialize())).expect("recovery after CSV");
    mine(1);

    let (bypass_graph, _, _) = prepare(&keys, &secret);
    let bypass = build_operator_bypass_tx(&keys, &bypass_graph).unwrap();
    let reason = reject_reason(&hex::encode(&bypass.serialize()));
    assert!(script_reject(&reason), "{reason}");

    let (honest_graph, _, _) = prepare(&keys, &secret);
    let honest_open = open_claim(&secret, &AddClaim::honest(operands()), operands()).unwrap();
    let (assert_out, v1) = assert_claim(&keys, &honest_graph, &honest_open);
    let payout = build_payout_tx(&keys, &honest_graph, assert_out.clone(), v1).unwrap();
    let reason = reject_reason(&hex::encode(&payout.serialize()));
    assert!(reason.contains("non-BIP68-final"), "{reason}");

    let honest_disprove =
        build_disprove_tx(&keys, &honest_graph, assert_out.clone(), v1, &honest_open).unwrap();
    let reason = reject_reason(&hex::encode(&honest_disprove.serialize()));
    assert!(script_reject(&reason), "{reason}");

    mine(T_CHALLENGE);
    send(&hex::encode(&payout.serialize())).expect("honest payout after CSV");
    mine(1);

    let (cheat_graph, _, _) = prepare(&keys, &secret);
    let cheat = AddClaim {
        property_id: 1,
        a: 5,
        b: 6,
        c: 20,
    };
    let cheat_open = open_claim(&secret, &cheat, operands()).unwrap();
    let (cheat_out, vbad) = assert_claim(&keys, &cheat_graph, &cheat_open);
    let early_cheat_payout = build_payout_tx(&keys, &cheat_graph, cheat_out.clone(), vbad).unwrap();
    let reason = reject_reason(&hex::encode(&early_cheat_payout.serialize()));
    assert!(reason.contains("non-BIP68-final"), "{reason}");
    let disprove = build_disprove_tx(&keys, &cheat_graph, cheat_out, vbad, &cheat_open).unwrap();
    send(&hex::encode(&disprove.serialize())).expect("false claim disproved");
    mine(1);

    // Same claimed sum c = 11 is honest for 5+6 and false for 4+6. Script
    // uses the operands committed at setup, not values chosen at Assert.
    let other = BoundOperands::new(4, 6).unwrap();
    let other_pk = secret.public_key();
    let other_vault_script = mastercoin_bitvm::script::vault_script(
        &keys.operator.compressed_pubkey(),
        keys.setup.pubkeys(),
        &keys.recovery.compressed_pubkey(),
        T_RECOVER,
        &other_pk,
        other,
    )
    .unwrap();
    let (other_vault, other_value) = fund_vault(&other_vault_script);
    let other_graph =
        VaultGraph::presign(&keys, other_pk, other, other_vault, other_value).unwrap();
    let claim_11 = AddClaim {
        property_id: 1,
        a: 4,
        b: 6,
        c: 11,
    };
    assert!(!claim_11.is_correct_add());
    let open_11 = open_claim(&secret, &claim_11, other).unwrap();
    let (other_out, other_v) = assert_claim(&keys, &other_graph, &open_11);
    let other_disprove =
        build_disprove_tx(&keys, &other_graph, other_out, other_v, &open_11).unwrap();
    send(&hex::encode(&other_disprove.serialize()))
        .expect("c=11 disproved against setup operands 4+6");
    mine(1);

    let mismatch = AddClaim {
        property_id: 1,
        a: 5,
        b: 6,
        c: 11,
    };
    let err = open_claim(&secret, &mismatch, other).unwrap_err();
    assert!(
        err.to_string()
            .contains("do not match the values committed at setup"),
        "{err}"
    );
}
