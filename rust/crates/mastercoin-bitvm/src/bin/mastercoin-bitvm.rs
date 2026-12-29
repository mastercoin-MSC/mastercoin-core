//! Local drill for the MSC BitVM dispute slice. Refuses mainnet at key construction.

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_payout_tx, chain_input, evaluate_chain,
    first_false_step, require_test_network, verify_p2wsh_spend, MscClaim, RoleKeys, VaultGraph,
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
    let claim = MscClaim {
        property_id: 1,
        amount: 1_0000_0000,
        pegout_txid: [0x42; 32],
        destination_spk_hash: [0x24; 32],
    };
    let graph = VaultGraph::honest(&keys, &claim).map_err(|e| e.to_string())?;
    let vault = OutPoint {
        txid: [0x01; 32],
        vout: 0,
    };
    let assert_tx =
        build_assert_tx(&keys, &graph, vault, VAULT_VALUE_SATS).map_err(|e| e.to_string())?;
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
        VAULT_VALUE_SATS - mastercoin_bitvm::FEE_SATS,
    )
    .map_err(|e| e.to_string())?;
    early.inputs[0].sequence = 0;
    if verify_p2wsh_spend(
        &early,
        0,
        VAULT_VALUE_SATS - mastercoin_bitvm::FEE_SATS,
        &graph.assert_spk,
    )
    .is_ok()
    {
        return Err("payout with sequence 0 passed CSV".into());
    }
    println!("honest payout rejected at sequence 0");

    let mut bad = evaluate_chain(chain_input(&claim));
    bad[2][0] ^= 0xff;
    let bad_graph = VaultGraph::build(&keys, &claim, bad).map_err(|e| e.to_string())?;
    let idx = first_false_step(&bad).ok_or("expected a false step")?;
    let disprove = build_disprove_tx(
        &keys,
        &bad_graph,
        assert_out,
        VAULT_VALUE_SATS - mastercoin_bitvm::FEE_SATS,
        bad[idx],
        bad[idx + 1],
        idx as u32,
    )
    .map_err(|e| e.to_string())?;
    verify_p2wsh_spend(
        &disprove,
        0,
        VAULT_VALUE_SATS - mastercoin_bitvm::FEE_SATS,
        &bad_graph.assert_spk,
    )
    .map_err(|e| e.to_string())?;
    println!("disprove accepted; vault principal routed to recovery");
    Ok(())
}
