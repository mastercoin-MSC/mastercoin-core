//! Local drill for the MSC BitVM dispute slice. Refuses mainnet at key construction.

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_payout_tx, open_claim, require_test_network,
    verify_p2wsh_spend, AddClaim, BoundOperands, LamportSecret, RoleKeys, VaultGraph, FEE_SATS,
    VAULT_VALUE_SATS,
};
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let network = Network::Regtest;
    require_test_network(network).map_err(|e| e.to_string())?;
    let keys = RoleKeys::from_seeds(network).map_err(|e| e.to_string())?;
    let secret = LamportSecret::from_seed(&[0x44; 32]);
    let vault = OutPoint {
        txid: [0x01; 32],
        vout: 0,
    };
    let operands = BoundOperands::new(5, 6).map_err(|e| e.to_string())?;
    let graph = VaultGraph::presign(
        &keys,
        secret.public_key(),
        operands,
        vault,
        VAULT_VALUE_SATS,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "vault_script_bytes={} vault_ops={} assert_script_bytes={} assert_ops={}",
        graph.vault_script.len(),
        mastercoin_bitvm::script::script_op_count(&graph.vault_script).map_err(|e| e.to_string())?,
        graph.assert_script.len(),
        mastercoin_bitvm::script::script_op_count(&graph.assert_script)
            .map_err(|e| e.to_string())?
    );

    let honest =
        open_claim(&secret, &AddClaim::honest(operands), operands).map_err(|e| e.to_string())?;
    let assert_tx = build_assert_tx(&keys, &graph, &honest).map_err(|e| e.to_string())?;
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk)
        .map_err(|e| e.to_string())?;
    let assert_out = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let mut early = build_payout_tx(
        &keys,
        &graph,
        assert_out.clone(),
        VAULT_VALUE_SATS - FEE_SATS,
    )
    .map_err(|e| e.to_string())?;
    early.inputs[0].sequence = 0;
    if verify_p2wsh_spend(&early, 0, VAULT_VALUE_SATS - FEE_SATS, &graph.assert_spk).is_ok() {
        return Err("payout with sequence 0 passed CSV".into());
    }
    println!("honest payout rejected at sequence 0");

    let cheat = AddClaim {
        property_id: 1,
        a: 5,
        b: 6,
        c: 20,
    };
    let cheat_open = open_claim(&secret, &cheat, operands).map_err(|e| e.to_string())?;
    let cheat_assert = build_assert_tx(&keys, &graph, &cheat_open).map_err(|e| e.to_string())?;
    verify_p2wsh_spend(&cheat_assert, 0, VAULT_VALUE_SATS, &graph.vault_spk)
        .map_err(|e| e.to_string())?;
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: cheat_assert.txid_bytes(),
            vout: 0,
        },
        VAULT_VALUE_SATS - FEE_SATS,
        &cheat_open,
    )
    .map_err(|e| e.to_string())?;
    verify_p2wsh_spend(&disprove, 0, VAULT_VALUE_SATS - FEE_SATS, &graph.assert_spk)
        .map_err(|e| e.to_string())?;
    println!("disprove accepted; vault principal routed to recovery");
    Ok(())
}
