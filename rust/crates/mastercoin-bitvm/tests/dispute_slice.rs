//! Observable dispute behavior for the pre-signed optimistic graph.

use mastercoin_bitvm::{
    build_assert_tx, build_disprove_tx, build_operator_bypass_tx, build_payout_tx, build_recover_tx,
    find_equivocation, open_claim, require_local_rpc, require_test_network, verify_p2wsh_spend,
    AddClaim, DisputeEvent, DisputeMachine, DisputeState, LamportPublic, LamportSecret, RoleKeys,
    SetupAuth, Settlement, VaultGraph, CLAIM_BITS, FEE_SATS, T_CHALLENGE, T_RECOVER,
    VAULT_VALUE_SATS,
};
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

fn keys() -> RoleKeys {
    RoleKeys::from_seeds(Network::Regtest).unwrap()
}

fn vault_op() -> OutPoint {
    OutPoint {
        txid: [0x07; 32],
        vout: 0,
    }
}

fn lamport() -> LamportSecret {
    LamportSecret::from_seed(&[0x44; 32])
}

fn presign(keys: &RoleKeys) -> VaultGraph {
    VaultGraph::presign(keys, lamport().public_key(), vault_op(), VAULT_VALUE_SATS).unwrap()
}

fn honest_claim() -> AddClaim {
    AddClaim::honest(5, 6)
}

fn cheat_claim() -> AddClaim {
    AddClaim {
        property_id: 1,
        a: 5,
        b: 6,
        c: 20,
    }
}

#[test]
fn seed_constructor_refuses_mainnet_builders_do_not_take_a_network() {
    assert!(require_test_network(Network::Mainnet).is_err());
    assert!(require_test_network(Network::Regtest).is_ok());
    assert!(require_test_network(Network::Testnet).is_ok());
    assert!(RoleKeys::from_seeds(Network::Mainnet).is_err());
    assert!(SetupAuth::from_seed(Network::Mainnet).is_err());
    assert!(SetupAuth::from_seed(Network::Regtest).is_ok());
    assert!(require_local_rpc("http://127.0.0.1:18443").is_ok());
    assert!(require_local_rpc("https://mempool.space").is_err());
    assert!(require_local_rpc("http://127.0.0.1:pass@evil.example:18443").is_err());
    assert!(require_local_rpc("http://127.0.0.1:").is_err());
}

#[test]
fn scripts_fit_p2wsh_limit() {
    let keys = keys();
    let graph = presign(&keys);
    let vault_ops = mastercoin_bitvm::script::script_op_count(&graph.vault_script).unwrap();
    let assert_ops = mastercoin_bitvm::script::script_op_count(&graph.assert_script).unwrap();
    assert!(graph.vault_script.len() <= 3_600);
    assert!(graph.assert_script.len() <= 3_600);
    assert!(vault_ops <= 201, "vault ops {vault_ops}");
    assert!(assert_ops <= 201, "assert ops {assert_ops}");
    assert!(vault_ops > 50);
    assert!(assert_ops > 50);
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
    let graph = presign(&keys);
    let openings = open_claim(&lamport(), &honest_claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, &openings).unwrap();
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

    let mut bad_sighash = payout.clone();
    let sig = &mut bad_sighash.inputs[0].witness[0];
    assert_eq!(sig.last().copied(), Some(0x01));
    *sig.last_mut().unwrap() = 0x02;
    let err = verify_p2wsh_spend(&bad_sighash, 0, value, &graph.assert_spk).unwrap_err();
    assert!(
        err.to_string().contains("CHECKSIG") || err.to_string().contains("script"),
        "{err}"
    );
}

#[test]
fn operator_cannot_bypass_assert() {
    let keys = keys();
    let graph = presign(&keys);
    let bypass = build_operator_bypass_tx(&keys, &graph).unwrap();
    let err = verify_p2wsh_spend(&bypass, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap_err();
    assert!(
        err.to_string().contains("CHECKSIG") || err.to_string().contains("script"),
        "{err}"
    );
    let openings = open_claim(&lamport(), &honest_claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, &openings).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
}

#[test]
fn honest_claim_cannot_be_disproved() {
    let keys = keys();
    let graph = presign(&keys);
    let openings = open_claim(&lamport(), &honest_claim()).unwrap();
    let assert_tx = build_assert_tx(&keys, &graph, &openings).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: assert_tx.txid_bytes(),
            vout: 0,
        },
        value,
        &openings,
    )
    .unwrap();
    let err = verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap_err();
    assert!(err.to_string().contains("script"), "{err}");
}

#[test]
fn cheat_disprove_uses_setup_sigs_created_before_the_claim() {
    let keys = keys();
    let secret = lamport();
    let graph = VaultGraph::presign(
        &keys,
        secret.public_key(),
        vault_op(),
        VAULT_VALUE_SATS,
    )
    .unwrap();
    let presigned_assert = graph.setup_assert_sig.clone();
    let presigned_disprove = graph.setup_disprove_sig.clone();
    let presigned_payout = graph.setup_payout_sig.clone();

    let claim = cheat_claim();
    assert!(!claim.is_correct_add());
    let openings = open_claim(&secret, &claim).unwrap();
    assert_eq!(graph.setup_assert_sig, presigned_assert);
    assert_eq!(graph.setup_disprove_sig, presigned_disprove);
    assert_eq!(graph.setup_payout_sig, presigned_payout);

    let assert_tx = build_assert_tx(&keys, &graph, &openings).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
    assert!(assert_tx.inputs[0]
        .witness
        .iter()
        .any(|item| item == &presigned_assert));

    let value = VAULT_VALUE_SATS - FEE_SATS;
    let prev = OutPoint {
        txid: assert_tx.txid_bytes(),
        vout: 0,
    };
    let disprove = build_disprove_tx(&keys, &graph, prev.clone(), value, &openings).unwrap();
    assert!(disprove.inputs[0]
        .witness
        .iter()
        .any(|item| item == &presigned_disprove));
    verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap();

    let payout = build_payout_tx(&keys, &graph, prev, value).unwrap();
    verify_p2wsh_spend(&payout, 0, value, &graph.assert_spk).unwrap();
}

#[test]
fn wrong_preimage_cannot_assert() {
    let keys = keys();
    let graph = presign(&keys);
    let mut openings = open_claim(&lamport(), &honest_claim()).unwrap();
    openings.revealed[0][0] ^= 1;
    let assert_tx = build_assert_tx(&keys, &graph, &openings).unwrap();
    assert!(verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).is_err());
}

#[test]
fn vault_recovery_requires_csv() {
    let keys = keys();
    let graph = presign(&keys);
    let mut recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    recover.inputs[0].sequence = 1;
    let err = verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap_err();
    assert!(err.to_string().contains("CSV"), "{err}");
    let recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    assert_eq!(recover.inputs[0].sequence, T_RECOVER);
    verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
}

#[test]
fn lamport_equivocation_is_detected() {
    let sk = LamportSecret::from_seed(&[0x99; 32]);
    let pk = sk.public_key();
    let a = honest_claim();
    let b = cheat_claim();
    let sig_a = open_claim(&sk, &a).unwrap();
    let sig_b = open_claim(&sk, &b).unwrap();
    assert!(pk.verify_bits(&a.bits(), &sig_a));
    assert!(find_equivocation(&pk, &a.bits(), &sig_a, &b.bits(), &sig_b).is_some());
}

#[test]
fn machine_happy_path() {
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
        claim: honest_claim(),
    })
    .unwrap();
    m.apply(DisputeEvent::Payout).unwrap();
    assert_eq!(m.state, DisputeState::Settled(Settlement::OperatorPaid));
}

#[test]
fn non_32_byte_preimage_is_rejected_by_script() {
    let keys = keys();
    let graph = presign(&keys);
    let openings = open_claim(&lamport(), &honest_claim()).unwrap();
    let mut assert_tx = build_assert_tx(&keys, &graph, &openings).unwrap();
    verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
    assert_eq!(assert_tx.inputs[0].witness[0].len(), 32);
    assert_tx.inputs[0].witness[0].push(0x00);
    let err = verify_p2wsh_spend(&assert_tx, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap_err();
    assert!(
        err.to_string().contains("EQUALVERIFY") || err.to_string().contains("script"),
        "{err}"
    );

    let cheat = open_claim(&lamport(), &cheat_claim()).unwrap();
    let cheat_assert = build_assert_tx(&keys, &graph, &cheat).unwrap();
    let value = VAULT_VALUE_SATS - FEE_SATS;
    let mut disprove = build_disprove_tx(
        &keys,
        &graph,
        OutPoint {
            txid: cheat_assert.txid_bytes(),
            vout: 0,
        },
        value,
        &cheat,
    )
    .unwrap();
    verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap();
    assert_eq!(disprove.inputs[0].witness[0].len(), 32);
    disprove.inputs[0].witness[0].push(0x00);
    let err = verify_p2wsh_spend(&disprove, 0, value, &graph.assert_spk).unwrap_err();
    assert!(
        err.to_string().contains("EQUALVERIFY") || err.to_string().contains("script"),
        "{err}"
    );
    assert_eq!(CLAIM_BITS, 12);
}

#[test]
fn repeated_lamport_hashes_are_rejected_before_script_build() {
    let keys = keys();
    let pk = lamport().public_key();
    let mut within = *pk.hashes();
    within[8][1] = within[8][0];
    assert!(LamportPublic::new(within).is_err());

    let mut across = *pk.hashes();
    across[1][0] = across[0][1];
    assert!(LamportPublic::new(across).is_err());

    assert!(VaultGraph::presign(&keys, pk.clone(), vault_op(), VAULT_VALUE_SATS).is_ok());
    let vault = mastercoin_bitvm::script::vault_script(
        &keys.operator.compressed_pubkey(),
        &keys.setup.compressed_pubkey(),
        &keys.recovery.compressed_pubkey(),
        T_RECOVER,
        &pk,
    );
    assert!(vault.is_ok());
}

#[test]
fn recovery_rejects_time_typed_csv_sequence() {
    let keys = keys();
    let graph = presign(&keys);
    let mut recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    recover.inputs[0].sequence = T_RECOVER | 0x0040_0000;
    let err = verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap_err();
    assert!(err.to_string().contains("CSV"), "{err}");
    let recover = build_recover_tx(&keys, &graph, vault_op(), VAULT_VALUE_SATS).unwrap();
    verify_p2wsh_spend(&recover, 0, VAULT_VALUE_SATS, &graph.vault_spk).unwrap();
}
