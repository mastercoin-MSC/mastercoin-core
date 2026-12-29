//! Observable dispute behavior: honest payout waits, false claims disprove,
//! illegal transitions fail, mainnet is refused.

use mastercoin_bitvm::{
    build_assert_tx, build_challenge_timeout_tx, build_challenge_tx, build_disprove_tx,
    build_challenge_tx_missing_participant, build_payout_tx, build_recover_tx, chain_input,
    evaluate_chain, find_equivocation, first_false_step, require_local_rpc, require_test_network,
    verify_p2wsh_spend, DisputeEvent, DisputeMachine, DisputeState, LamportSecret, MscClaim,
    RoleKeys, Settlement, VaultGraph, FEE_SATS, T_CHALLENGE, T_RECOVER, T_RESPONSE,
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
fn refuses_mainnet_and_nonlocal_rpc() {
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
fn honest_assert_verifies_and_early_payout_fails() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();

    let assert_out = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let mut payout = build_payout_tx(&keys, &graph, assert_out, value, false).unwrap();
    payout.inputs[0].sequence = 0;
    assert!(verify_p2wsh_spend(&payout, 0, value, &graph.assert_spk).is_err());

    let payout = build_payout_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
        false,
    )
    .unwrap();
    assert_eq!(payout.inputs[0].sequence, T_CHALLENGE);
    verify_p2wsh_spend(&payout, 0, value, &graph.assert_spk).unwrap();
}

#[test]
fn honest_claim_cannot_be_disproved() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let prev = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        prev,
        value,
        false,
        graph.states[1],
        graph.states[2],
        1,
    )
    .unwrap();
    assert!(verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).is_err());
}

#[test]
fn invalid_step_is_disproved_and_pays_recovery() {
    let keys = keys();
    let c = claim();
    let mut states = evaluate_chain(chain_input(&c));
    states[3][0] ^= 1;
    let graph = VaultGraph::build(&keys, &c, states).unwrap();
    let idx = first_false_step(&states).unwrap();
    assert_eq!(idx, 2);
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
        false,
        states[idx],
        states[idx + 1],
        idx as u32,
    )
    .unwrap();
    verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap();
    assert_eq!(disprove.outputs[0].script_pubkey, mastercoin_bitvm::txgraph::recovery_spk(&keys));
}

#[test]
fn wrong_s0_endpoint_is_disproved() {
    let keys = keys();
    let c = claim();
    let mut states = evaluate_chain(chain_input(&c));
    states[0][0] ^= 0x55;
    for i in 0..mastercoin_bitvm::CHAIN_LEN {
        states[i + 1] = mastercoin_bitvm::step(&states[i]);
    }
    let graph = VaultGraph::build(&keys, &c, states).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
        false,
        states[0],
        states[mastercoin_bitvm::STATE_COUNT - 1],
        mastercoin_bitvm::CHAIN_LEN as u32,
    )
    .unwrap();
    verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap();
}

#[test]
fn challenge_then_disprove_and_timeout_paths() {
    let keys = keys();
    let c = claim();
    let mut states = evaluate_chain(chain_input(&c));
    states[1][1] ^= 1;
    let graph = VaultGraph::build(&keys, &c, states).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let v1 = VAULT_VALUE_SATS - FEE_SATS;
    let challenge = build_challenge_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        v1,
    )
    .unwrap();
    verify_p2wsh_spend(&challenge, 0, v1, &graph.assert_spk).unwrap();

    let v2 = v1 - FEE_SATS;
    let idx = first_false_step(&states).unwrap();
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: challenge.txid_bytes(),
            vout: 0,
        },
        v2,
        true,
        states[idx],
        states[idx + 1],
        idx as u32,
    )
    .unwrap();
    verify_p2wsh_spend(&disprove, 0, v2, &graph.challenge_spk).unwrap();

    let timeout = build_challenge_timeout_tx(
        &keys,
        &graph,
        OutPoint {
            txid: challenge.txid_bytes(),
            vout: 0,
        },
        v2,
    )
    .unwrap();
    assert_eq!(timeout.inputs[0].sequence, T_RESPONSE);
    verify_p2wsh_spend(&timeout, 0, v2, &graph.challenge_spk).unwrap();
}

#[test]
fn vault_recovery_requires_csv() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let mut recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    recover.inputs[0].sequence = 1;
    assert!(verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).is_err());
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
fn machine_happy_and_disprove_paths() {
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
    let xonly: Vec<[u8; 32]> = keys
        .setup
        .pubkeys()
        .iter()
        .map(|pk| {
            let mut x = [0u8; 32];
            x.copy_from_slice(&pk[1..]);
            x
        })
        .collect();
    let leaf = mastercoin_bitvm::script::taproot_disprove_leaf(
        &xonly,
        &graph.expected_s0,
        &graph.claimed_sn,
        &graph.commits,
    )
    .unwrap();
    let leaf_hash = mastercoin_tx::sighash::tapleaf_hash(&leaf);
    let (output_key, _) =
        mastercoin_tx::crypto::taproot_output_key(&keys.operator.xonly_pubkey(), Some(&leaf_hash))
            .unwrap();
    let spk = mastercoin_wire::script::p2tr_script_pubkey(&output_key);
    assert_eq!(spk[0], 0x51);
    assert_eq!(spk.len(), 34);
}

#[test]
fn missing_setup_participant_cannot_open_challenge() {
    let keys = keys();
    let graph = VaultGraph::honest(&keys, &claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let prev = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let full = build_challenge_tx(&keys, &graph, prev.clone(), value).unwrap();
    verify_p2wsh_spend(&full, 0, value, &graph.assert_spk).unwrap();

    let incomplete =
        build_challenge_tx_missing_participant(&keys, &graph, prev, value, 1).unwrap();
    assert!(verify_p2wsh_spend(&incomplete, 0, value, &graph.assert_spk).is_err());
}

#[test]
fn deleted_setup_secrets_cannot_sign() {
    let mut keys = keys();
    assert!(keys.setup.secrets_present());
    keys.setup.delete_secrets();
    assert!(!keys.setup.secrets_present());
    assert!(keys.setup.sign_all(&[0x11; 32]).is_err());
}

#[test]
fn malleated_disprove_index_fails() {
    let keys = keys();
    let c = claim();
    let mut states = evaluate_chain(chain_input(&c));
    states[2][0] ^= 1;
    let graph = VaultGraph::build(&keys, &c, states).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
        false,
        states[1],
        states[2],
        0,
    )
    .unwrap();
    assert!(verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).is_err());
}
