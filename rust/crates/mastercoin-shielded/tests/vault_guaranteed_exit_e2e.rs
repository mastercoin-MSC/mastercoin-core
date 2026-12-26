//! End-to-end & adversarial test suite for #306 BTC vault guaranteed exit:
//! - Live L1 vault funding (`build_vault_funding_tx`)
//! - Live L1 cooperative OP_IF rotation (`build_cooperative_rotation_tx`)
//! - Quorum-death unilateral exit + 500 sat/vB CPFP bump on smallest 10,000-sat vault
//! - Unified `ShieldedPoolState` + `BindingRegistry` + `ExitLedger` closing the
//!   L1-exit + in-pool double-spend seam in both race directions + WAL replay.

use mastercoin_shielded::exit_l1::{
    build_and_serialize_exit, classify_vault_spend, VaultSpendBranch,
};
use mastercoin_shielded::force_exit::{
    derive_nullifier, ConfirmedExitEvidence, Outpoint, VaultDescriptor, VaultOuterForm,
    CLTV_DECREMENT_STEP, EXIT_MARKER,
};
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{
    asset_generator, mul_g_ct, point_add, scalar_mul_ct, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::vault_tx::{
    build_cooperative_rotation_tx, build_cpfp_exit_bump_tx, build_vault_funding_tx, FundingUtxo,
    VaultTxError,
};
use mastercoin_tx::SecretKey;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::p2wpkh_script_pubkey;
use mastercoin_wire::Network;

fn tagged_hash(prefix: &[u8], tag: u8) -> [u8; 32] {
    let mut buf = Vec::with_capacity(prefix.len() + 1);
    buf.extend_from_slice(prefix);
    buf.push(tag);
    sha256(&buf)
}

fn secret_bytes(tag: u8) -> [u8; 32] {
    tagged_hash(b"msc-vault-e2e-key", tag)
}

fn pubkey_for(tag: u8) -> [u8; 33] {
    SecretKey::from_bytes(secret_bytes(tag), Network::Regtest)
        .expect("valid key")
        .compressed_pubkey()
}

fn p2wpkh_for(tag: u8) -> Vec<u8> {
    p2wpkh_script_pubkey(&hash160(&pubkey_for(tag)))
}

fn dummy_note_commitment(tag: u8) -> [u8; 33] {
    let s = Scalar::from_be_bytes_mod_n(&secret_bytes(tag));
    mul_g_ct(s).to_bytes()
}

struct TestNote {
    commitment: [u8; 33],
    note_pk: [u8; 33],
    blinding: Scalar,
    note_sk: Scalar,
    amount: u64,
    asset_id: u32,
}

fn make_m2_note(asset_id: u32, amount: u64, seed_tag: u8) -> TestNote {
    let note_sk = Scalar::from_be_bytes_mod_n(&secret_bytes(seed_tag));
    let blinding = Scalar::from_be_bytes_mod_n(&secret_bytes(seed_tag.wrapping_add(100)));
    let h_asset = asset_generator(asset_id);
    let cm = point_add(scalar_mul_ct(Scalar::from_u64(amount), h_asset), mul_g_ct(blinding));
    let pk = mul_g_ct(note_sk);
    TestNote {
        commitment: cm.to_bytes(),
        note_pk: pk.to_bytes(),
        blinding,
        note_sk,
        amount,
        asset_id,
    }
}

#[test]
fn live_vault_funding_cooperative_rotation_and_500_sat_vb_cpfp_exit_on_10k_vault() {
    let alice_sk = secret_bytes(1);
    let alice_pk = pubkey_for(1);
    let bob_sk = secret_bytes(2);
    let bob_pk = pubkey_for(2);
    let op1_sk = secret_bytes(11);
    let op2_sk = secret_bytes(12);
    let op3_sk = secret_bytes(13);
    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let fee_sk = secret_bytes(21);
    let anchor_sk = secret_bytes(22);

    let note_cm = dummy_note_commitment(40);
    let alice_preimage = sha256(b"alice-exit-preimage");
    let bob_preimage = sha256(b"bob-exit-preimage");
    let denom_sats = 10_000u64; // Smallest supported denomination!
    let funding_height = 200_000u32;

    // 1. Alice directly funds a 10,000-sat canonical P2WSH vault from her P2WPKH UTXO.
    let fund_utxo = FundingUtxo {
        outpoint: Outpoint {
            tx_hash: [0x11; 32],
            vout: 0,
        },
        value_sats: 50_000,
    };
    let funded = build_vault_funding_tx(
        &[fund_utxo],
        &alice_sk,
        alice_pk,
        operators,
        denom_sats,
        funding_height,
        alice_preimage,
        note_cm,
        5,
        Network::Regtest,
    )
    .expect("direct vault funding must succeed");

    assert_eq!(funded.tx.outputs[0].value, denom_sats);
    assert_eq!(funded.tx.outputs[0].script_pubkey, funded.vault.script_pubkey().unwrap());
    assert_eq!(funded.vault_outpoint.vout, 0);
    assert_eq!(funded.exit_package.vault_outpoint, funded.vault_outpoint);
    assert_eq!(funded.change_sats + funded.fee_sats + denom_sats, 50_000);
    assert!(funded.fee_sats >= funded.vsize * 5);

    // 2. Cooperative rotation: Alice + operators (passed in reversed order op3, op1 to
    // prove automatic script-order sorting!) rotate the vault to Bob with decremented CLTV.
    let rot_fee_utxo = FundingUtxo {
        outpoint: Outpoint {
            tx_hash: [0x22; 32],
            vout: 1,
        },
        value_sats: 20_000,
    };
    let rotated = build_cooperative_rotation_tx(
        funded.vault_outpoint,
        &funded.vault,
        &alice_sk,
        [&op3_sk, &op1_sk], // deliberately out of operator_pubkeys order
        bob_pk,
        bob_preimage,
        note_cm,
        rot_fee_utxo,
        &fee_sk,
        10,
        Network::Regtest,
    )
    .expect("cooperative rotation must succeed");

    assert_eq!(rotated.tx.outputs[0].value, denom_sats, "pegged backing never erodes");
    assert_eq!(rotated.new_vault.cltv_height(), funded.vault.cltv_height() - CLTV_DECREMENT_STEP);
    assert_eq!(rotated.new_vault.holder_pubkey(), &bob_pk);
    assert_eq!(
        classify_vault_spend(&rotated.tx.inputs[0]),
        VaultSpendBranch::Cooperative,
        "scanners must classify rotation as Cooperative, never UnilateralExit"
    );
    assert_eq!(rotated.change_sats + rotated.fee_sats, 20_000);

    // 3. QUORUM DEATH: All 3 operators vanish. Mempool spikes to 500 sat/vB (where a
    // 10,000-sat vault alone CANNOT pay 267 * 500 = 133,500 sats!).
    // Bob builds his unilateral exit at 1 sat/vB (preserving payout + 1,000-sat anchor)...
    let bob_payout_spk = p2wpkh_for(2);
    let bob_anchor_spk = p2wpkh_for(22);
    let parent_exit = build_and_serialize_exit(
        &rotated.new_exit_package,
        &bob_sk,
        1, // low parent rate so 10,000-sat vault clears payout + 1,000-sat anchor
        rotated.new_vault.cltv_height(),
        &bob_payout_spk,
        &bob_anchor_spk,
    )
    .expect("1 sat/vB unilateral exit must build for 10,000-sat vault");
    assert_eq!(
        classify_vault_spend(&parent_exit.tx.inputs[0]),
        VaultSpendBranch::UnilateralExit
    );

    // ...and attaches a 500 sat/vB CPFP child bump spending the 1,000-sat anchor + external UTXO!
    let bump_fee_utxo = FundingUtxo {
        outpoint: Outpoint {
            tx_hash: [0x33; 32],
            vout: 0,
        },
        value_sats: 500_000,
    };
    let bump = build_cpfp_exit_bump_tx(
        &parent_exit,
        &anchor_sk,
        bump_fee_utxo,
        &fee_sk,
        &bob_payout_spk,
        500, // extreme 500 sat/vB fee spike!
        Network::Regtest,
    )
    .expect("CPFP child bump must lift 10,000-sat vault exit to 500 sat/vB");

    assert!(
        bump.effective_fee_rate_sat_per_vb >= 500,
        "combined package fee rate {} must meet 500 sat/vB target",
        bump.effective_fee_rate_sat_per_vb
    );
    assert_eq!(bump.tx.inputs[0].previous_output.txid, parent_exit.tx.txid_bytes());
    assert_eq!(bump.tx.inputs[0].previous_output.vout, 2);
    assert_eq!(
        bump.change_sats + bump.child_fee_sats,
        1_000 + bump_fee_utxo.value_sats
    );

    // 4. Adversarial refusals: duplicate operator key, non-member operator, wrong holder key.
    assert_eq!(
        build_cooperative_rotation_tx(
            funded.vault_outpoint,
            &funded.vault,
            &alice_sk,
            [&op1_sk, &op1_sk],
            bob_pk,
            bob_preimage,
            note_cm,
            rot_fee_utxo,
            &fee_sk,
            10,
            Network::Regtest,
        )
        .unwrap_err(),
        VaultTxError::DuplicateOperator
    );
    let outsider_sk = secret_bytes(99);
    assert!(matches!(
        build_cooperative_rotation_tx(
            funded.vault_outpoint,
            &funded.vault,
            &alice_sk,
            [&op1_sk, &outsider_sk],
            bob_pk,
            bob_preimage,
            note_cm,
            rot_fee_utxo,
            &fee_sk,
            10,
            Network::Regtest,
        ),
        Err(VaultTxError::OperatorNotInVault(1))
    ));
    assert!(matches!(
        build_cooperative_rotation_tx(
            funded.vault_outpoint,
            &funded.vault,
            &bob_sk, // Bob cannot rotate Alice's vault!
            [&op1_sk, &op2_sk],
            bob_pk,
            bob_preimage,
            note_cm,
            rot_fee_utxo,
            &fee_sk,
            10,
            Network::Regtest,
        ),
        Err(VaultTxError::KeyMismatch(_))
    ));
}

#[test]
fn unified_pool_closes_l1_exit_plus_inpool_double_spend_in_both_race_directions_and_wal_replays() {
    let tmp_dir = std::env::temp_dir().join(format!("msc-vault-pool-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let wal_path = tmp_dir.join("pool.wal");
    let _ = std::fs::remove_file(&wal_path);

    let pool_id = sha256(b"msc-unified-306-test-pool");
    let allowed_assets = vec![0u32, 1u32]; // 0 = BTC, 1 = MSC
    let mut pool = ShieldedPoolState::new(pool_id, allowed_assets.clone(), 4, Some(wal_path.clone()))
        .expect("pool init");

    let operators = [pubkey_for(51), pubkey_for(52), pubkey_for(53)];
    let holders = [pubkey_for(61), pubkey_for(62), pubkey_for(63), pubkey_for(64)];

    // Create 4 real M2 shielded notes backed by 4 canonical BTC vaults (10,000 sats each).
    let mut notes = Vec::new();
    let mut vaults = Vec::new();
    let mut outpoints = Vec::new();
    for i in 0..4usize {
        let note = make_m2_note(0, 10_000, 70 + i as u8);
        let op = Outpoint {
            tx_hash: tagged_hash(b"vault-utxo", i as u8),
            vout: 0,
        };
        let pre_hash = tagged_hash(b"preimage", i as u8);
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            holders[i],
            operators,
            200_000,
            pre_hash,
        )
        .expect("canonical vault");
        let (note_idx, bind_idx) = pool
            .peg_in_vault_backed(
                note.commitment,
                note.note_pk,
                vec![0xAB; 32],
                op,
                vault.clone(),
                2, // signet
            )
            .expect("vault-backed pegin");
        assert_eq!(note_idx, i);
        assert_eq!(bind_idx, i as u64);
        notes.push(note);
        vaults.push(vault);
        outpoints.push(op);
    }

    // Duplicate vault binding must be refused without mutating state.
    let dup_note = make_m2_note(0, 10_000, 88);
    let root_before_dup = pool.state_root();
    assert!(pool
        .peg_in_vault_backed(
            dup_note.commitment,
            dup_note.note_pk,
            vec![0xCD; 16],
            outpoints[0], // already bound!
            vaults[0].clone(),
            2,
        )
        .is_err());
    assert_eq!(pool.state_root(), root_before_dup);
    assert_eq!(pool.notes.len(), 4);

    // Rotate note 0's vault from holder 0 -> holder 1 (operator-only attempt must fail).
    let rot_op = Outpoint {
        tx_hash: sha256(b"rotated-vault-0"),
        vout: 0,
    };
    let rot_pre_hash = sha256(b"rotated-preimage-0");
    assert!(pool
        .rotate_bound_vault(
            notes[0].commitment,
            outpoints[0],
            rot_op,
            holders[1],
            rot_pre_hash,
            operators[0], // operator cannot authorize rotation!
        )
        .is_err());
    pool.rotate_bound_vault(
        notes[0].commitment,
        outpoints[0],
        rot_op,
        holders[1],
        rot_pre_hash,
        holders[0],
    )
    .expect("holder-authorized rotation must succeed");

    // --- RACE DIRECTION 1: L1 exit confirmed FIRST -> in-pool spend MUST BE REFUSED ---
    let note0_cm = notes[0].commitment;
    let nf0 = derive_nullifier(&note0_cm, &rot_op);
    let mut opret0 = Vec::from(EXIT_MARKER.as_slice());
    opret0.extend_from_slice(&nf0);
    let ev0 = ConfirmedExitEvidence {
        vault_outpoint: rot_op,
        nullifier: nf0,
        nullifier_opreturn: opret0,
    };
    assert!(pool.import_confirmed_l1_exit(&ev0).expect("import L1 exit 0"));
    assert_eq!(pool.unexited_note_indices(), vec![1, 2, 3]);

    // Build a cryptographically valid M2 Triptych transfer trying to double-spend note 0 in-pool.
    let ring_pts = pool.ring_points().expect("ring points");
    let recip_pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(91))).to_bytes();
    let (double_spend_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: notes[0].amount,
            asset_id: notes[0].asset_id,
            blinding: notes[0].blinding,
            note_sk: notes[0].note_sk,
        }],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: recip_pk,
            envelope_bytes: vec![0xEE; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build M2 transfer for note 0");
    let double_spend_bytes = double_spend_tx.serialize();

    // Both immediate submit AND queued batch submit MUST reject note 0!
    let err_submit = pool
        .submit_transfer_m2(&double_spend_bytes)
        .expect_err("L1-exited note must be rejected by submit_transfer_m2");
    assert!(err_submit.contains("force-exited on L1"), "got: {err_submit}");
    let err_queue = pool
        .queue_transfer_m2(&double_spend_bytes)
        .expect_err("L1-exited note must be rejected by queue_transfer_m2");
    assert!(err_queue.contains("force-exited on L1"), "got: {err_queue}");

    // Post-exit rotation of note 0 must also be refused.
    assert!(pool
        .rotate_bound_vault(
            note0_cm,
            rot_op,
            Outpoint {
                tx_hash: sha256(b"post-exit-rot"),
                vout: 0,
            },
            holders[2],
            sha256(b"post-exit-pre"),
            holders[1],
        )
        .is_err());

    // --- RACE DIRECTION 2: Queue in-pool transfer FIRST, THEN L1 exit confirms before flush ---
    // Add one more vault-backed note (index 4) so unexited ring of size 4 is [1, 2, 3, 4].
    let note4 = make_m2_note(0, 10_000, 74);
    let op4 = Outpoint {
        tx_hash: sha256(b"vault-utxo-4"),
        vout: 0,
    };
    let vault4 = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(65),
        operators,
        200_000,
        sha256(b"preimage-4"),
    )
    .unwrap();
    pool.peg_in_vault_backed(
        note4.commitment,
        note4.note_pk,
        vec![0xAB; 32],
        op4,
        vault4,
        2,
    )
    .unwrap();

    let ring_pts2 = pool.ring_points().unwrap();
    let (racing_tx, _) = prove_transfer_m2(
        &ring_pts2,
        pool_id,
        &allowed_assets,
        &[DecoyInputWitnessM2 {
            ring_indices: vec![1, 2, 3, 4],
            secret_pos_in_ring: 0, // spending note 1
            amount: notes[1].amount,
            asset_id: notes[1].asset_id,
            blinding: notes[1].blinding,
            note_sk: notes[1].note_sk,
        }],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: recip_pk,
            envelope_bytes: vec![0xFF; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build racing transfer for note 1");
    pool.queue_transfer_m2(&racing_tx.serialize())
        .expect("note 1 is unexited so queueing initially succeeds");
    assert_eq!(pool.pending_epoch_txs.len(), 1);

    // Before epoch flushes, note 1's L1 unilateral force-exit confirms!
    let note1_cm = notes[1].commitment;
    let nf1 = derive_nullifier(&note1_cm, &outpoints[1]);
    let mut opret1 = Vec::from(EXIT_MARKER.as_slice());
    opret1.extend_from_slice(&nf1);
    let ev1 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[1],
        nullifier: nf1,
        nullifier_opreturn: opret1,
    };
    assert!(pool.import_confirmed_l1_exit(&ev1).expect("import L1 exit 1"));
    assert_eq!(
        pool.pending_epoch_txs.len(),
        0,
        "confirming L1 exit MUST immediately purge conflicting queued transfer"
    );

    // Flushing the epoch commits cleanly with zero double-spend.
    let (_cp, _opret) = pool.flush_epoch(None).expect("flush epoch after purge");
    assert_eq!(pool.notes.len(), 5, "purged racing transfer must not mint output notes");

    // --- WAL CRASH RECOVERY: replaying the WAL reproduces exact unified state ---
    let (replayed, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, allowed_assets, 4, &wal_path)
            .expect("WAL replay must succeed");
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), pool.state_root());
    assert_eq!(replayed.exit_registry.root(), pool.exit_registry.root());
    assert_eq!(replayed.exit_ledger.spent_notes(), pool.exit_ledger.spent_notes());
    assert_eq!(replayed.unexited_note_indices(), pool.unexited_note_indices());
    assert_eq!(replayed.vault_descriptors.len(), pool.vault_descriptors.len());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
