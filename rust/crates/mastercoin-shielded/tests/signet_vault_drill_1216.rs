//! Tests for Milestone #1216 Signet/Regtest BTC vault rehearsal,
//! arbitrary-address seed-only recovery, BIP-125 RBF exit bumping,
//! cooperative unshield, and cross-language golden vector parity.

use mastercoin_shielded::exit_l1::is_standard_spendable_script;
use mastercoin_shielded::force_exit::{
    Outpoint, VaultDescriptor, VaultOuterForm, CLTV_INITIAL_DELAY, CPFP_ANCHOR_SATS,
    EXIT_TX_MAX_VSIZE_VB,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::signet_vault_drill::{
    audit_drill_exit_tx, build_and_sign_cooperative_unshield, build_and_sign_drill_exit,
    build_rbf_bumped_drill_exit, derive_drill_exit_preimage, derive_drill_holder_pubkey,
    derive_drill_holder_secret, recover_rehearsal_vaults_to_address, DrillCandidateUtxo,
    RehearsalVaultDescriptor, SignetDrillError, DRILL_EXIT_SEQUENCE, MAX_DRILL_RECOVERY_WORK,
    SIGNET_REHEARSAL_CLTV_DELAY,
};
use mastercoin_tx::{bip143_p2wsh_sighash, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;

const SIGNET_HEIGHT: u32 = 337_812;

fn op_secrets() -> [[u8; 32]; 3] {
    [
        sha256(b"milestone-1216-op-1"),
        sha256(b"milestone-1216-op-2"),
        sha256(b"milestone-1216-op-3"),
    ]
}

fn op_pubkeys(net: Network) -> [[u8; 33]; 3] {
    let secs = op_secrets();
    [
        SecretKey::from_bytes(secs[0], net).unwrap().compressed_pubkey(),
        SecretKey::from_bytes(secs[1], net).unwrap().compressed_pubkey(),
        SecretKey::from_bytes(secs[2], net).unwrap().compressed_pubkey(),
    ]
}

#[test]
fn mainnet_is_strictly_refused_across_descriptor_and_recovery() {
    let seed = [0x11u8; 32];
    let holder_pk = derive_drill_holder_pubkey(&seed, 0);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 0));
    let quorum = op_pubkeys(Network::Testnet);

    let err = RehearsalVaultDescriptor::new(
        Network::Mainnet,
        10_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap_err();
    assert_eq!(err, SignetDrillError::MainnetForbidden);

    let rec_err = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &[],
        4,
        &[SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Mainnet,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(rec_err, SignetDrillError::MainnetForbidden);
}

#[test]
fn witness_script_matches_production_vault_descriptor_byte_for_byte() {
    let seed = [0x22u8; 32];
    let holder_pk = derive_drill_holder_pubkey(&seed, 3);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 3));
    let quorum = op_pubkeys(Network::Testnet);

    let prod = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        100_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        preimage_hash,
    )
    .unwrap();
    let rehearsal = RehearsalVaultDescriptor::new(
        Network::Testnet,
        100_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        CLTV_INITIAL_DELAY,
        preimage_hash,
    )
    .unwrap();

    assert_eq!(rehearsal.cltv_height(), prod.cltv_height());
    assert_eq!(rehearsal.witness_script(), prod.witness_script());
    assert_eq!(rehearsal.script_pubkey(), prod.script_pubkey().unwrap());
}

#[test]
fn seed_only_recovery_to_arbitrary_p2wpkh_and_p2tr_addresses_and_rbf_bump() {
    let seed = [0x42u8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let idx = 5u32;
    let holder_pk = derive_drill_holder_pubkey(&seed, idx);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, idx));
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        100_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();

    let outpoint = Outpoint {
        tx_hash: [0xAB; 32],
        vout: 1,
    };
    let utxos = vec![DrillCandidateUtxo {
        outpoint,
        value_sats: 100_000,
        script_pubkey: vault.script_pubkey(),
        funding_height: SIGNET_HEIGHT,
    }];

    // Arbitrary external P2WPKH destination (`tb1q...`).
    let ext_p2wpkh = Address::p2wpkh_from_pubkey(
        &SecretKey::from_bytes(sha256(b"external-p2wpkh"), Network::Testnet)
            .unwrap()
            .compressed_pubkey(),
        Network::Testnet,
    );
    // Arbitrary external Taproot P2TR destination (`tb1p...`).
    let ext_p2tr = Address::p2tr_from_xonly(&[0x77u8; 32], Network::Testnet);
    assert!(ext_p2tr.encode().starts_with("tb1p"));
    assert!(is_standard_spendable_script(&ext_p2tr.script_pubkey()));

    for dest in [&ext_p2wpkh, &ext_p2tr] {
        let recovered = recover_rehearsal_vaults_to_address(
            &seed,
            &quorum,
            &utxos,
            10,
            &[SIGNET_REHEARSAL_CLTV_DELAY, CLTV_INITIAL_DELAY],
            Network::Testnet,
            Some(dest),
            Some(&ext_p2wpkh),
        )
        .unwrap();
        assert_eq!(recovered.len(), 1);
        let rec = &recovered[0];
        assert_eq!(rec.index, idx);
        assert_eq!(rec.cltv_delay_blocks, SIGNET_REHEARSAL_CLTV_DELAY);
        assert_eq!(rec.payout_address, *dest);

        let holder_sec = rec.holder_secret(&seed);
        let at_height = vault.cltv_height();
        let initial = build_and_sign_drill_exit(rec, &holder_sec, 1, at_height).unwrap();
        assert_eq!(initial.sequence, DRILL_EXIT_SEQUENCE);
        assert_eq!(initial.locktime, vault.cltv_height());
        assert_eq!(initial.anchor_sats, CPFP_ANCHOR_SATS);
        assert_eq!(initial.payout_address, dest.encode());
        audit_drill_exit_tx(&initial.raw, rec).unwrap();

        // Non-increasing RBF fee rate must fail closed.
        assert_eq!(
            build_rbf_bumped_drill_exit(rec, &holder_sec, &initial, 1, at_height).unwrap_err(),
            SignetDrillError::RbfFeeNotIncreased
        );

        // Strictly higher fee rate produces audited RBF replacement with new txid.
        let bumped = build_rbf_bumped_drill_exit(rec, &holder_sec, &initial, 5, at_height).unwrap();
        assert!(bumped.fee_sats > initial.fee_sats);
        assert_eq!(bumped.payout_sats, initial.payout_sats - (bumped.fee_sats - initial.fee_sats));
        assert_ne!(bumped.txid_hex, initial.txid_hex);
        assert_eq!(bumped.sequence, DRILL_EXIT_SEQUENCE);
        audit_drill_exit_tx(&bumped.raw, rec).unwrap();
    }
}

#[test]
fn cooperative_unshield_to_arbitrary_external_address_verifies_all_three_sigs() {
    let seed = [0x55u8; 32];
    let holder_sec = derive_drill_holder_secret(&seed, 0);
    let holder_pk = derive_drill_holder_pubkey(&seed, 0);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 0));
    let op_secs = op_secrets();
    let quorum = op_pubkeys(Network::Testnet);

    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        100_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let outpoint = Outpoint {
        tx_hash: [0xCD; 32],
        vout: 0,
    };
    let ext_p2tr = Address::p2tr_from_xonly(&[0x33u8; 32], Network::Testnet);

    // Wrong operator order fails closed.
    assert_eq!(
        build_and_sign_cooperative_unshield(
            &vault,
            outpoint,
            &holder_sec,
            (2, &op_secs[2]),
            (0, &op_secs[0]),
            &ext_p2tr,
            500,
        )
        .unwrap_err(),
        SignetDrillError::DuplicateOperator
    );

    let spent = build_and_sign_cooperative_unshield(
        &vault,
        outpoint,
        &holder_sec,
        (0, &op_secs[0]),
        (2, &op_secs[2]),
        &ext_p2tr,
        500,
    )
    .unwrap();
    assert_eq!(spent.payout_sats, 99_500);
    assert_eq!(spent.payout_address, ext_p2tr.encode());
    let w = &spent.tx.inputs[0].witness;
    assert_eq!(w.len(), 6);
    assert!(w[0].is_empty(), "BIP-147 NULLDUMMY");
    assert_eq!(w[4], vec![0x01], "MINIMALIF OP_IF selector");
    assert_eq!(w[5], vault.witness_script());

    let sighash = bip143_p2wsh_sighash(&spent.tx, 0, &vault.witness_script(), 100_000).unwrap();
    assert!(verify_ecdsa_der(&quorum[0], &sighash, &w[1][..w[1].len() - 1]).unwrap());
    assert!(verify_ecdsa_der(&quorum[2], &sighash, &w[2][..w[2].len() - 1]).unwrap());
    assert!(verify_ecdsa_der(&holder_pk, &sighash, &w[3][..w[3].len() - 1]).unwrap());
}

#[test]
fn negative_rejects_mainnet_payout_addr_immature_cltv_dust_fee_and_tampered_witness() {
    let seed = [0x66u8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let holder_pk = derive_drill_holder_pubkey(&seed, 0);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 0));
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        10_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let outpoint = Outpoint {
        tx_hash: [0xEE; 32],
        vout: 0,
    };
    let utxos = vec![DrillCandidateUtxo {
        outpoint,
        value_sats: 10_000,
        script_pubkey: vault.script_pubkey(),
        funding_height: SIGNET_HEIGHT,
    }];

    // Mainnet destination address must be refused on Signet recovery.
    let mainnet_dest = Address::p2wpkh_from_pubkey(&holder_pk, Network::Mainnet);
    assert_eq!(
        recover_rehearsal_vaults_to_address(
            &seed,
            &quorum,
            &utxos,
            1,
            &[SIGNET_REHEARSAL_CLTV_DELAY],
            Network::Testnet,
            Some(&mainnet_dest),
            None,
        )
        .unwrap_err(),
        SignetDrillError::MainnetForbidden
    );

    let rec = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &utxos,
        1,
        &[SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Testnet,
        None,
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    let holder_sec = rec.holder_secret(&seed);

    // Immature CLTV rejected.
    assert_eq!(
        build_and_sign_drill_exit(&rec, &holder_sec, 1, vault.cltv_height() - 1).unwrap_err(),
        SignetDrillError::CltvNotMature
    );

    // Fee rate eating below MIN_PAYOUT_SATS (5,460) rejected on 10,000-sat vault.
    assert!(matches!(
        build_and_sign_drill_exit(&rec, &holder_sec, 20, vault.cltv_height()).unwrap_err(),
        SignetDrillError::FeeEatsPayoutFloor { .. }
    ));

    // Tampered witness rejected by audit.
    let mut good = build_and_sign_drill_exit(&rec, &holder_sec, 1, vault.cltv_height()).unwrap();
    good.tx.inputs[0].witness[1][0] ^= 0x01;
    let tampered_raw = good.tx.serialize();
    assert_eq!(
        audit_drill_exit_tx(&tampered_raw, &rec).unwrap_err(),
        SignetDrillError::BadPreimage
    );

    // Ruling-5 check rejects mutated witness_script.
    let mut bad_ws = vault.witness_script();
    bad_ws[0] = 0x64;
    assert!(matches!(
        vault.verify_ruling5_and_script(&vault.script_pubkey(), &bad_ws),
        Err(SignetDrillError::AuditMismatch(_))
    ));
}

#[test]
fn golden_cross_language_vector_for_web_exit_lab() {
    // Deterministic vector shared bit-for-bit with `web/mastercoin-btc-exit/test/exit_lab_test.mjs`.
    let seed = [0x11u8; 32];
    let index = 0u32;
    let quorum = op_pubkeys(Network::Testnet);
    let holder_pk = derive_drill_holder_pubkey(&seed, index);
    let preimage = derive_drill_exit_preimage(&seed, index);
    let preimage_hash = sha256(&preimage);
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        10_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let ws = vault.witness_script();
    let addr = vault.p2wsh_address().encode();
    println!(
        "GOLDEN_VECTOR holder_pk={} op1={} op2={} op3={} preimage_hash={} ws_len={} ws_hex={} p2wsh_addr={} cltv_height={}",
        hex::encode(&holder_pk),
        hex::encode(&quorum[0]),
        hex::encode(&quorum[1]),
        hex::encode(&quorum[2]),
        hex::encode(&preimage_hash),
        ws.len(),
        hex::encode(&ws),
        addr,
        vault.cltv_height(),
    );
    assert_eq!(
        addr,
        "tb1qcj0y89klgfglqzmauew3tmyxsr2gef7k8kwd5232kv3zctk9ntqqkf7k38"
    );
    assert_eq!(ws.len(), 219);
    assert_eq!(
        hex::encode(&ws),
        "6321027ad0931a096529af9a4f280a1f04e03c7045d65db0d647357907702697ba908aad522103b989bb9cdd4e01742ff6f77a665dd7ebcaaa3cab308bfa3aa54e16ad8bcafad921030b1a1807f7b1cdb9de158d7154a38fd788da4d47aa4e416d1de45bca4fe445702103f7f9000e0494505748a114879b9b6d4aa7c120ac3ea23bfcfc9ecfc65069026d53ae67039a2705b175a820aa2202b19fad5594628ed6a887ee49c485312217d7448d1b64c230a1dd1ee1718821027ad0931a096529af9a4f280a1f04e03c7045d65db0d647357907702697ba908aac68"
    );
    assert_eq!(vault.cltv_height(), 337_818);
}

#[test]
fn recovered_vault_debug_redacts_exit_preimage() {
    let seed = [0x77u8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let holder_pk = derive_drill_holder_pubkey(&seed, 2);
    let preimage = derive_drill_exit_preimage(&seed, 2);
    let preimage_hash = sha256(&preimage);
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        10_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let utxos = vec![DrillCandidateUtxo {
        outpoint: Outpoint {
            tx_hash: [0x12; 32],
            vout: 0,
        },
        value_sats: 10_000,
        script_pubkey: vault.script_pubkey(),
        funding_height: SIGNET_HEIGHT,
    }];
    let rec = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &utxos,
        4,
        &[SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Testnet,
        None,
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    let dbg = format!("{rec:?}");
    assert!(dbg.contains("[redacted]"), "Debug output must redact exit_preimage");
    assert!(
        !dbg.contains(&hex::encode(&preimage)),
        "Debug output must not leak hex exit_preimage"
    );
    assert!(
        !dbg.contains(&format!("{preimage:?}")),
        "Debug output must not leak decimal exit_preimage"
    );
}

#[test]
fn duplicate_cltv_delays_deduplicated_and_duplicate_outpoints_rejected() {
    let seed = [0x88u8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let holder_pk = derive_drill_holder_pubkey(&seed, 0);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 0));
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        10_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let u = DrillCandidateUtxo {
        outpoint: Outpoint {
            tx_hash: [0x34; 32],
            vout: 1,
        },
        value_sats: 10_000,
        script_pubkey: vault.script_pubkey(),
        funding_height: SIGNET_HEIGHT,
    };

    // Duplicate CLTV delays must collapse to a single recovered vault.
    let deduped = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &[u.clone()],
        2,
        &[SIGNET_REHEARSAL_CLTV_DELAY, SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Testnet,
        None,
        None,
    )
    .unwrap();
    assert_eq!(deduped.len(), 1);

    // Duplicate candidate outpoints must fail closed.
    let err = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &[u.clone(), u],
        2,
        &[SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Testnet,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(
        err,
        SignetDrillError::AuditMismatch("duplicate candidate outpoint")
    );
}

#[test]
fn p2tr_payout_and_p2tr_anchor_measured_vsize_within_bound_and_non32_preimage_rejected() {
    let seed = [0x99u8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let holder_pk = derive_drill_holder_pubkey(&seed, 0);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 0));
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        100_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let ext_p2tr = Address::p2tr_from_xonly(&[0x5au8; 32], Network::Testnet);
    let utxos = vec![DrillCandidateUtxo {
        outpoint: Outpoint {
            tx_hash: [0x56; 32],
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: vault.script_pubkey(),
        funding_height: SIGNET_HEIGHT,
    }];
    let rec = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &utxos,
        2,
        &[SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Testnet,
        Some(&ext_p2tr),
        Some(&ext_p2tr),
    )
    .unwrap()
    .pop()
    .unwrap();
    let holder_sec = rec.holder_secret(&seed);
    let mut exit = build_and_sign_drill_exit(&rec, &holder_sec, 1, vault.cltv_height()).unwrap();
    assert!(
        exit.vsize <= EXIT_TX_MAX_VSIZE_VB,
        "measured vsize {} exceeded {}",
        exit.vsize,
        EXIT_TX_MAX_VSIZE_VB
    );
    audit_drill_exit_tx(&exit.raw, &rec).unwrap();

    // Non-32-byte preimage witness element must fail closed before hashing.
    exit.tx.inputs[0].witness[1].push(0x00);
    let bad_raw = exit.tx.serialize();
    assert_eq!(
        audit_drill_exit_tx(&bad_raw, &rec).unwrap_err(),
        SignetDrillError::AuditMismatch("exit preimage must be 32 bytes")
    );
}

#[test]
fn audit_refuses_mainnet_and_mismatched_network_destinations_on_recovered_vault() {
    let seed = [0xaau8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let holder_pk = derive_drill_holder_pubkey(&seed, 0);
    let preimage_hash = sha256(&derive_drill_exit_preimage(&seed, 0));
    let vault = RehearsalVaultDescriptor::new(
        Network::Testnet,
        100_000,
        holder_pk,
        quorum,
        SIGNET_HEIGHT,
        SIGNET_REHEARSAL_CLTV_DELAY,
        preimage_hash,
    )
    .unwrap();
    let utxos = vec![DrillCandidateUtxo {
        outpoint: Outpoint {
            tx_hash: [0x78; 32],
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: vault.script_pubkey(),
        funding_height: SIGNET_HEIGHT,
    }];
    let rec = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &utxos,
        1,
        &[SIGNET_REHEARSAL_CLTV_DELAY],
        Network::Testnet,
        None,
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    let holder_sec = rec.holder_secret(&seed);
    let exit = build_and_sign_drill_exit(&rec, &holder_sec, 1, vault.cltv_height()).unwrap();
    audit_drill_exit_tx(&exit.raw, &rec).unwrap();

    // Hand-constructed RecoveredDrillVault with Mainnet payout_address must fail closed.
    let mut bad_payout = rec.clone();
    bad_payout.payout_address = Address::p2tr_from_xonly(&[0x33u8; 32], Network::Mainnet);
    assert_eq!(
        audit_drill_exit_tx(&exit.raw, &bad_payout).unwrap_err(),
        SignetDrillError::MainnetForbidden
    );

    // Hand-constructed RecoveredDrillVault with Mainnet anchor_address must fail closed.
    let mut bad_anchor = rec.clone();
    bad_anchor.anchor_address = Address::p2tr_from_xonly(&[0x44u8; 32], Network::Mainnet);
    assert_eq!(
        audit_drill_exit_tx(&exit.raw, &bad_anchor).unwrap_err(),
        SignetDrillError::MainnetForbidden
    );

    // Cross-network (Regtest address on Testnet vault) must also fail closed.
    let mut bad_net = rec;
    bad_net.payout_address = Address::p2tr_from_xonly(&[0x55u8; 32], Network::Regtest);
    assert_eq!(
        audit_drill_exit_tx(&exit.raw, &bad_net).unwrap_err(),
        SignetDrillError::NetworkMismatch("payout_address")
    );
}

#[test]
fn recovery_refuses_cpu_dos_work_exceeding_max_drill_recovery_work() {
    let seed = [0xbbu8; 32];
    let quorum = op_pubkeys(Network::Testnet);
    let mut dummy_spk = vec![0x00, 0x20];
    dummy_spk.extend_from_slice(&[0x42u8; 32]);

    // 11 unique funding heights × 10 unique delays × 10_000 indices = 1_100_000 > MAX_DRILL_RECOVERY_WORK.
    let mut utxos = Vec::new();
    for h in 0u32..11 {
        let mut tx_hash = [0u8; 32];
        tx_hash[0] = h as u8;
        utxos.push(DrillCandidateUtxo {
            outpoint: Outpoint { tx_hash, vout: 0 },
            value_sats: 10_000,
            script_pubkey: dummy_spk.clone(),
            funding_height: SIGNET_HEIGHT + h,
        });
    }
    let delays: Vec<u32> = (1u32..=10).collect();
    let max_index: u32 = 9_999;
    assert!(
        (u64::from(max_index) + 1) * (utxos.len() as u64) * (delays.len() as u64)
            > MAX_DRILL_RECOVERY_WORK
    );

    let err = recover_rehearsal_vaults_to_address(
        &seed,
        &quorum,
        &utxos,
        max_index,
        &delays,
        Network::Testnet,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(
        err,
        SignetDrillError::AuditMismatch("recovery scan work exceeds MAX_DRILL_RECOVERY_WORK")
    );
}
