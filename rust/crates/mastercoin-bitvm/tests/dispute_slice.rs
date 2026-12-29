//! Observable dispute behavior after the QA graph fix.

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_operator_bypass_tx, build_payout_tx, build_recover_tx,
    chain_input, evaluate_chain, find_equivocation, first_false_step, require_local_rpc,
    require_test_network, verify_p2wsh_spend, DisputeEvent, DisputeMachine, DisputeState,
    LamportSecret, MscClaim, RoleKeys, Settlement, VaultGraph, FEE_SATS, T_CHALLENGE, T_RECOVER,
    VAULT_VALUE_SATS,
};
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

fn claim() -> MscClaim {
    MscClaim {
        property_id: 1,
        amount: 50_000_000,
        pegout_txid: [0xab; 32],
        destination_spk_hash: [0xcd; 32],
    }
}

fn keys() -> RoleKeys {
    RoleKeys::from_seeds(Network::Regtest).unwrap()
}

fn vault_op() -> OutPoint {
    OutPoint {
        txid: [0x07; 32],
        vout: 0,
    }
}

#[test]
fn seed_constructor_refuses_mainnet_builders_do_not_take_a_network() {
    assert!(require_test_network(Network::Mainnet).is_err());
    assert!(require_test_network(Network::Regtest).is_ok());
    assert!(require_test_network(Network::Testnet).is_ok());
    assert!(RoleKeys::from_seeds(Network::Mainnet).is_err());
    assert!(require_local_rpc("http://127.0.0.1:18443").is_ok());
    assert!(require_local_rpc("https://mempool.space").is_err());
}

#[test]
fn machine_rejects_wrong_order() {
    let mut m = DisputeMachine::new();
    assert!(m.apply(DisputeEvent::Payout).is_err());
    m.apply(DisputeEvent::Fund {
        vault: vault_op(),
        value_sats: VAULT_VALUE_SATS,
    })
    .unwrap();
    assert!(m.apply(DisputeEvent::Disprove).is_err());
}

#[test]
fn honest_assert_and_delayed_payout_verify() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();

    let value = VAULT_VALUE_SATS - FEE_SATS;
    let mut payout = build_payout_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
    )
    .unwrap();
    payout.inputs[0].sequence = 0;
    let early = verify_p2wsh_spend(&payout, 0, value, &graph.assert_spk).unwrap_err();
    assert!(early.to_string().contains("CSV"), "{early}");

    let payout = build_payout_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
    )
    .unwrap();
    assert_eq!(payout.inputs[0].sequence, T_CHALLENGE);
    verify_p2wsh_spend(&payout, 0, value, &graph.assert_spk).unwrap();
}

#[test]
fn operator_cannot_bypass_assert() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let bypass = build_operator_bypass_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let err = verify_p2wsh_spend(&bypass, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap_err();
    assert!(
        err.to_string().contains("CHECKSIG") || err.to_string().contains("script"),
        "{err}"
    );
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
}

#[test]
fn honest_claim_cannot_be_disproved_at_any_step() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let prev = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    for index in 0..mastercoin_bitvm::CHAIN_LEN {
        let disprove = build_disprove_tx(
            &keys,
            &graph,
            prev.clone(),
            value,
            graph.states[index],
            graph.states[index + 1],
            index as u32,
        )
        .unwrap();
        let err = verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap_err();
        assert!(err.to_string().contains("script"), "{err}");
    }
}

#[test]
fn unbound_endpoint_values_cannot_disprove_an_honest_claim() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let mut fake0 = graph.states[0];
    fake0[0] ^= 1;
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
        fake0,
        graph.states[1],
        0,
    )
    .unwrap();
    assert!(verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).is_err());
}

#[test]
fn setup_refuses_wrong_s0() {
    let keys = keys();
    let c = claim();
    let mut states = evaluate_chain(chain_input(&c));
    states[0][0] ^= 0x55;
    assert!(VaultGraph::build(&keys, &c, states).is_err());
}

#[test]
fn false_step_is_disproved_and_cannot_be_paid_out() {
    let keys = keys();
    let c = claim();
    let mut states = evaluate_chain(chain_input(&c));
    states[3][0] ^= 1;
    let graph = VaultGraph::build(&keys, &c, states).unwrap();
    let idx = first_false_step(&states).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let prev = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        prev.clone(),
        value,
        states[idx],
        states[idx + 1],
        idx as u32,
    )
    .unwrap();
    verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap();

    let payout = build_payout_tx(&keys, &graph, prev, value).unwrap();
    let err = verify_p2wsh_spend(&payout, 0, value, &graph.assert_spk).unwrap_err();
    assert!(err.to_string().contains("EQUALVERIFY") || err.to_string().contains("script"), "{err}");
}

#[test]
fn vault_recovery_requires_csv() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let mut recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    recover.inputs[0].sequence = 1;
    let err = verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap_err();
    assert!(err.to_string().contains("CSV"), "{err}");
    let recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    assert_eq!(recover.inputs[0].sequence, T_RECOVER);
    verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
}

#[test]
fn lamport_equivocation_is_detected_off_chain() {
    let sk = LamportSecret::from_seed(&[0x99; 32]);
    let pk = sk.public_key();
    let msg_a = [0x01; 32];
    let msg_b = [0x02; 32];
    let sig_a = sk.sign(&msg_a);
    let sig_b = sk.sign(&msg_b);
    assert!(pk.verify(&msg_a, &sig_a));
    assert!(find_equivocation(&pk, &msg_a, &sig_a, &msg_b, &sig_b).is_some());
}

#[test]
fn machine_happy_path() {
    let c = claim();
    let graph_commits = mastercoin_bitvm::commitments(&evaluate_chain(chain_input(&c)));
    let mut m = DisputeMachine::new();
    m.apply(DisputeEvent::Fund {
        vault: vault_op(),
        value_sats: VAULT_VALUE_SATS,
    })
    .unwrap();
    m.apply(DisputeEvent::Assert {
        assert_out: OutPoint {
            txid: [0x08; 32],
            vout: 0,
        },
        value_sats: VAULT_VALUE_SATS - FEE_SATS,
        claim: c,
        commits: graph_commits,
        claimed_sn: [0; 32],
    })
    .unwrap();
    m.apply(DisputeEvent::Payout).unwrap();
    assert_eq!(m.state, DisputeState::Settled(Settlement::OperatorPaid));
}

#[test]
fn taproot_disprove_leaf_builds_a_bip341_output() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let leaf = mastercoin_bitvm::script::taproot_disprove_leaf(
        &keys.setup.xonly_pubkey(),
        &graph.commits,
    )
    .unwrap();
    let leaf_hash = mastercoin_tx::sighash::tapleaf_hash(&leaf);
    let (output_key, _) =
        mastercoin_tx::crypto::taproot_output_key(&keys.setup.xonly_pubkey(), Some(&leaf_hash))
            .unwrap();
    let spk = mastercoin_wire::script::p2tr_script_pubkey(&output_key);
    assert_eq!(spk[0], 0x51);
    assert_eq!(spk.len(), 34);
}
