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
    derive_nullifier, ConfirmedExitEvidence, ForceExitError, Outpoint, VaultDescriptor,
    VaultOuterForm, CLTV_DECREMENT_STEP, EXIT_MARKER,
};
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{
    asset_generator, mul_g_ct, point_add, scalar_mul_ct, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::shielded::SchnorrProof;
use mastercoin_shielded::spent_registry::{
    prove_canonical_nullifier, prove_vault_value_opening, vault_value_proof_context,
    CanonicalNullifierProof,
};
use mastercoin_shielded::swap_lock::{
    complete_adaptor_balance_sig, prove_transfer_m2_adaptor, ShieldedAdaptorLockM2,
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

fn canonical_pin(note: &TestNote) -> ([u8; 33], CanonicalNullifierProof) {
    prove_canonical_nullifier(note.note_sk, &note.commitment)
}

/// Value-opening proof for a 10_000-sat signet (tag 2) vault bind.
fn vault_value_proof(
    pool_id: &[u8; 32],
    op: &Outpoint,
    note: &TestNote,
    j: &[u8; 33],
) -> SchnorrProof {
    let ctx = vault_value_proof_context(
        pool_id,
        2,
        &op.tx_hash,
        op.vout,
        10_000,
        &note.commitment,
        &note.note_pk,
        j,
    );
    prove_vault_value_opening(note.blinding, &ctx)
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
        let (pin_j, pin_proof) = canonical_pin(&note);
        let vproof = vault_value_proof(&pool_id, &op, &note, &pin_j);
        let (note_idx, bind_idx) = pool
            .peg_in_vault_backed(
                note.commitment,
                note.note_pk,
                vec![0xAB; 32],
                op,
                vault.clone(),
                2, // signet
                pin_j,
                &pin_proof,
                &vproof,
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
    let (dup_pin_j, dup_pin_proof) = canonical_pin(&dup_note);
    let dup_vproof = vault_value_proof(&pool_id, &outpoints[0], &dup_note, &dup_pin_j);
    assert!(pool
        .peg_in_vault_backed(
            dup_note.commitment,
            dup_note.note_pk,
            vec![0xCD; 16],
            outpoints[0], // already bound!
            vaults[0].clone(),
            2,
            dup_pin_j,
            &dup_pin_proof,
            &dup_vproof,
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

    // --- RACE DIRECTION 2: in-pool spend of a vault-bound note is refused before any L1 exit ---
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
    let (pin4_j, pin4_proof) = canonical_pin(&note4);
    let vproof4 = vault_value_proof(&pool_id, &op4, &note4, &pin4_j);
    pool.peg_in_vault_backed(
        note4.commitment,
        note4.note_pk,
        vec![0xAB; 32],
        op4,
        vault4,
        2,
        pin4_j,
        &pin4_proof,
        &vproof4,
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
    // Fail-closed: a ring containing vault-bound notes is refused at queue
    // time until successor vault rotation exists, even though note 1 has
    // not yet exited on L1.
    let err_queue = pool
        .queue_transfer_m2(&racing_tx.serialize())
        .expect_err("vault-bound ring must be refused at queue time");
    assert!(err_queue.contains("vault-bound"), "got: {err_queue}");
    assert_eq!(pool.pending_epoch_txs.len(), 0);

    // Note 1's L1 unilateral force-exit still confirms normally.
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
        "refused racing transfer must never enter the pending queue"
    );

    // Flushing the epoch commits cleanly with zero double-spend.
    let (_cp, _opret) = pool.flush_epoch(None).expect("flush epoch after refusal");
    assert_eq!(pool.notes.len(), 5, "refused racing transfer must not mint output notes");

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
    // Rotation must remove the superseded outpoint from `vault_descriptors` so
    // rotated-away descriptors never accumulate in memory.
    assert!(
        !pool.vault_descriptors.contains_key(&(outpoints[0].tx_hash, outpoints[0].vout)),
        "superseded old_outpoint must be removed from vault_descriptors on rotation"
    );
    assert!(pool.vault_descriptors.contains_key(&(rot_op.tx_hash, rot_op.vout)));
    assert_eq!(pool.vault_descriptors.len(), 5);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn l1_force_exit_voids_locked_adaptor_swap_and_blocks_claim_and_refund_double_spend() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "msc-vault-swap-exit-test-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let wal_path = tmp_dir.join("pool.wal");
    let _ = std::fs::remove_file(&wal_path);

    let pool_id = sha256(b"msc-vault-swap-race-pool");
    let allowed_assets = vec![0u32, 1u32];
    let mut pool =
        ShieldedPoolState::new(pool_id, allowed_assets.clone(), 4, Some(wal_path.clone()))
            .expect("pool init");

    let operators = [pubkey_for(101), pubkey_for(102), pubkey_for(103)];
    let holders = [pubkey_for(111), pubkey_for(112), pubkey_for(113), pubkey_for(114)];

    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    let mut vaults = Vec::new();
    for i in 0..4usize {
        let note = make_m2_note(0, 10_000, 120 + i as u8);
        let op = Outpoint {
            tx_hash: tagged_hash(b"swap-vault-utxo", i as u8),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            holders[i],
            operators,
            200_000,
            tagged_hash(b"swap-vault-pre", i as u8),
        )
        .unwrap();
        let (pin_j, pin_proof) = canonical_pin(&note);
        let vproof = vault_value_proof(&pool_id, &op, &note, &pin_j);
        pool.peg_in_vault_backed(
            note.commitment,
            note.note_pk,
            vec![0xAA; 24],
            op,
            vault.clone(),
            2,
            pin_j,
            &pin_proof,
            &vproof,
        )
        .unwrap();
        notes.push(note);
        outpoints.push(op);
        vaults.push(vault);
    }

    // Build a real cryptographic ShieldedAdaptorLockM2 spending vault-backed note 0.
    let ring_pts = pool.ring_points().unwrap();
    let t_secret_scalar = Scalar::from_be_bytes_mod_n(&secret_bytes(200));
    let t_secret_be = t_secret_scalar.to_be_bytes();
    let t_point = mul_g_ct(t_secret_scalar);
    let t_secp = t_point.to_bytes();

    let taker_pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(201))).to_bytes();
    let maker_refund_pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(202))).to_bytes();

    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: notes[0].amount,
        asset_id: notes[0].asset_id,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };

    let (claim_tx_unsigned, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &[witness.clone()],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: taker_pk,
            envelope_bytes: vec![0x11; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_point,
    )
    .expect("prove claim adaptor branch");

    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: maker_refund_pk,
            envelope_bytes: vec![0x22; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("prove refund branch");

    let lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_secp,
        1, // refund_epoch = 1
        presig.clone(),
        claim_tx_unsigned,
        refund_tx,
    )
    .expect("build adaptor lock");
    let completed_sig =
        complete_adaptor_balance_sig(&presig, &t_secret_be, &t_secp).expect("complete sig");

    // 1. Fail-closed: locking a swap whose ring contains vault-bound
    //    notes is refused outright (claim/refund would mint an unbound
    //    successor that survives the original vault's L1 force-exit).
    let err_lock = pool
        .lock_adaptor_swap(&lock.serialize())
        .expect_err("vault-bound swap lock must be refused");
    assert!(err_lock.contains("vault-bound"), "got: {err_lock}");
    assert!(pool.swaps.is_empty(), "refused swap lock must not be stored");
    assert_eq!(pool.notes.len(), 4);

    // 1b. Defense-in-depth fixture: a Locked swap record can still exist
    //     from state created before the vault-bound gate (or a concurrent
    //     legacy writer). Lock the identical swap against a plain twin
    //     pool holding the same notes, then transplant the record so the
    //     L1-exit purge below is exercised on a real Locked record.
    let mut twin_pool =
        ShieldedPoolState::new(pool_id, allowed_assets.clone(), 4, None).unwrap();
    for note in &notes {
        twin_pool
            .peg_in(note.commitment, note.note_pk, vec![0xAA; 24])
            .unwrap();
    }
    let swap_id = twin_pool
        .lock_adaptor_swap(&lock.serialize())
        .expect("locking the same notes in a plain pool must succeed");
    let saved_swap_record = twin_pool.swaps.get(&swap_id).cloned().expect("swap locked");
    // Record-only transplant (registry reservations are crate-internal).
    pool.swaps.insert(swap_id, saved_swap_record.clone());
    assert_eq!(pool.notes.len(), 4);

    // 2. Attacker force-exits note 0's BTC vault unilaterally on L1 and pool imports it.
    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    let mut opret0 = Vec::from(EXIT_MARKER.as_slice());
    opret0.extend_from_slice(&nf0);
    let ev0 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[0],
        nullifier: nf0,
        nullifier_opreturn: opret0,
    };
    assert!(pool.import_confirmed_l1_exit(&ev0).expect("import L1 exit"));

    // 3. The conflicting Locked swap MUST be immediately purged on L1 exit import.
    assert!(
        !pool.swaps.contains_key(&swap_id),
        "L1 exit import must purge conflicting Locked adaptor swaps"
    );
    assert!(pool.claim_adaptor_swap(&swap_id, completed_sig.clone()).is_err());
    assert_eq!(pool.notes.len(), 4, "rejected claim must mint zero notes");

    // 4. Advance epoch to refund_epoch and verify refund is also rejected and mints zero notes.
    let _ = pool.flush_epoch(None).expect("flush to epoch 1");
    assert!(pool.refund_adaptor_swap(&swap_id).is_err());
    assert_eq!(pool.notes.len(), 4, "rejected refund must mint zero notes");

    // 5. WAL replay must match exact post-purge state root and empty swap table.
    let (replayed, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, allowed_assets.clone(), 4, &wal_path)
            .expect("WAL replay");
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), pool.state_root());
    assert!(replayed.swaps.is_empty());

    // 6. Defense-in-depth: even if a Locked swap record somehow coexisted with an exited note,
    // BOTH `claim_adaptor_swap` and `refund_adaptor_swap` MUST independently reject it.
    let mut defense_pool = ShieldedPoolState::new(pool_id, allowed_assets, 4, None).unwrap();
    for i in 0..4usize {
        let (pin_j, pin_proof) = canonical_pin(&notes[i]);
        let vproof = vault_value_proof(&pool_id, &outpoints[i], &notes[i], &pin_j);
        defense_pool
            .peg_in_vault_backed(
                notes[i].commitment,
                notes[i].note_pk,
                vec![0xAA; 24],
                outpoints[i],
                vaults[i].clone(),
                2,
                pin_j,
                &pin_proof,
                &vproof,
            )
            .unwrap();
    }
    defense_pool.import_confirmed_l1_exit(&ev0).unwrap();
    defense_pool.swaps.insert(swap_id, saved_swap_record);
    let err_claim = defense_pool
        .claim_adaptor_swap(&swap_id, completed_sig)
        .expect_err("defense-in-depth claim must reject exited ring");
    assert!(err_claim.contains("force-exited on L1"), "got: {err_claim}");
    assert_eq!(defense_pool.notes.len(), 4);

    defense_pool.epoch = 1;
    let err_refund = defense_pool
        .refund_adaptor_swap(&swap_id)
        .expect_err("defense-in-depth refund must reject exited ring");
    assert!(err_refund.contains("force-exited on L1"), "got: {err_refund}");
    assert_eq!(defense_pool.notes.len(), 4);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn vault_pegin_rejects_rebound_vault_and_vault_tx_rejects_u64_max_overflow_without_panic() {
    let pool_id = sha256(b"msc-vault-rebind-guard-pool");
    let mut pool = ShieldedPoolState::new(pool_id, vec![0u32], 4, None).unwrap();

    let operators = [pubkey_for(131), pubkey_for(132), pubkey_for(133)];
    let holder_a = pubkey_for(134);
    let holder_b = pubkey_for(135);
    let fresh_vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        holder_a,
        operators,
        200_000,
        sha256(b"fresh-pre"),
    )
    .unwrap();
    let rebound_vault = fresh_vault
        .rebind(holder_b, sha256(b"rebound-pre"))
        .expect("rebind_count == 1");
    assert_eq!(rebound_vault.rebind_count(), 1);

    let note = make_m2_note(0, 10_000, 140);
    let op = Outpoint {
        tx_hash: sha256(b"rebound-op"),
        vout: 0,
    };
    let root_before = pool.state_root();
    let (pin_j, pin_proof) = canonical_pin(&note);
    let vproof = vault_value_proof(&pool_id, &op, &note, &pin_j);
    let err = pool
        .peg_in_vault_backed(
            note.commitment,
            note.note_pk,
            vec![0x55; 8],
            op,
            rebound_vault,
            2,
            pin_j,
            &pin_proof,
            &vproof,
        )
        .expect_err("initial vault peg-in must reject rebind_count != 0");
    assert!(err.contains("rebind_count"), "got: {err}");
    assert_eq!(pool.state_root(), root_before);
    assert_eq!(pool.notes.len(), 0);
    // Failed first peg-in must not mutate `exit_registry.network_tag`.
    assert_eq!(pool.exit_registry.network_tag(), 0);

    // Checked arithmetic in `vault_tx.rs`: u64::MAX funding input + extreme fee rate must
    // return an error cleanly (never panic on saturating_add + underflow in debug builds).
    let funder_sk = secret_bytes(141);
    let max_utxo = FundingUtxo {
        outpoint: Outpoint {
            tx_hash: [0x99; 32],
            vout: 0,
        },
        value_sats: u64::MAX,
    };
    let extreme_rate = (u64::MAX - 100) / 152;
    let res = build_vault_funding_tx(
        &[max_utxo],
        &funder_sk,
        holder_a,
        operators,
        10_000_000,
        200_000,
        sha256(b"overflow-pre"),
        note.commitment,
        extreme_rate,
        Network::Regtest,
    );
    assert!(
        matches!(
            res,
            Err(VaultTxError::ForceExit(ForceExitError::Overflow))
                | Err(VaultTxError::FeeExceedsCap { .. })
                | Err(VaultTxError::InsufficientFunds { .. })
        ),
        "expected clean error on u64::MAX fee overflow, got: {res:?}"
    );

    // Checked arithmetic in `build_cpfp_exit_bump_tx`: extreme `parent.fee_sats == u64::MAX`
    // must return Overflow cleanly instead of panicking on `parent.fee_sats + target_child_fee`.
    let anchor_sk = secret_bytes(142);
    let fee_sk = secret_bytes(143);
    let holder_sk = secret_bytes(134);
    let funded = build_vault_funding_tx(
        &[FundingUtxo {
            outpoint: Outpoint {
                tx_hash: [0x77; 32],
                vout: 0,
            },
            value_sats: 50_000,
        }],
        &funder_sk,
        holder_a,
        operators,
        10_000,
        200_000,
        sha256(b"cpfp-ovf-pre"),
        note.commitment,
        2,
        Network::Regtest,
    )
    .unwrap();
    let mut parent_exit = build_and_serialize_exit(
        &funded.exit_package,
        &holder_sk,
        1,
        funded.vault.cltv_height(),
        &p2wpkh_for(134),
        &p2wpkh_for(142),
    )
    .unwrap();
    parent_exit.fee_sats = u64::MAX;
    let bump_res = build_cpfp_exit_bump_tx(
        &parent_exit,
        &anchor_sk,
        FundingUtxo {
            outpoint: Outpoint {
                tx_hash: [0x88; 32],
                vout: 0,
            },
            value_sats: 100_000,
        },
        &fee_sk,
        &p2wpkh_for(134),
        10,
        Network::Regtest,
    );
    assert_eq!(
        bump_res.unwrap_err(),
        VaultTxError::ForceExit(ForceExitError::Overflow)
    );
}
