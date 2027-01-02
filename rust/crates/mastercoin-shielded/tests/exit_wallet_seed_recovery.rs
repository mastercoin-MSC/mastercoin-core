//! Seed-only vault recovery tests for the Quorum-Death Exit Problem (#306).
//!
//! Simulates total local wallet file loss: vaulted UTXOs are created on L1,
//! all local `ExitPosition` / `ExitPackage` / `VaultDescriptor` state is
//! dropped, and the holder retains ONLY the 32-byte master seed.

use mastercoin_shielded::exit_wallet::{
    audit_signed_exit_with_fee_rate, build_signed_exit, derive_anchor_address,
    derive_exit_preimage, derive_holder_pubkey, derive_holder_secret, derive_note_commitment,
    derive_payout_address, recover_vaults_from_seed, recover_vaults_from_seed_on_network,
    CandidateVaultUtxo, ExitWalletError, VaultUtxoState, CLTV_GRID_STEPS, MAX_SEED_SCAN_INDEX,
};
use mastercoin_shielded::force_exit::{
    derive_nullifier, ForceExitError, Outpoint, VaultDescriptor, VaultOuterForm,
    CLTV_DECREMENT_STEP, CLTV_INITIAL_DELAY,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::SecretKey;
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;

fn pubkey_of(secret: &[u8; 32]) -> [u8; 33] {
    SecretKey::from_bytes(*secret, Network::Mainnet)
        .unwrap()
        .compressed_pubkey()
}

fn quorum_pks() -> [[u8; 33]; 3] {
    [
        pubkey_of(&sha256(b"seed-recovery-op-1")),
        pubkey_of(&sha256(b"seed-recovery-op-2")),
        pubkey_of(&sha256(b"seed-recovery-op-3")),
    ]
}

fn alt_quorum_pks() -> [[u8; 33]; 3] {
    [
        pubkey_of(&sha256(b"seed-recovery-alt-op-1")),
        pubkey_of(&sha256(b"seed-recovery-alt-op-2")),
        pubkey_of(&sha256(b"seed-recovery-alt-op-3")),
    ]
}

/// Helper to build a vault at `(index, rebind_steps)` and return its L1 UTXO
/// plus expected `(witness_script, cltv_height, nullifier)`.
fn mint_vault_utxo(
    seed: &[u8; 32],
    quorum: [[u8; 33]; 3],
    index: u32,
    rebind_steps: u32,
    denomination_sats: u64,
    funding_height: u32,
    vout: u32,
) -> (CandidateVaultUtxo, Vec<u8>, u32, [u8; 32]) {
    let holder_pk = derive_holder_pubkey(seed, index);
    let preimage = derive_exit_preimage(seed, index);
    let preimage_hash = sha256(&preimage);

    let mut vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        denomination_sats,
        holder_pk,
        quorum,
        funding_height,
        preimage_hash,
    )
    .unwrap();
    for _ in 0..rebind_steps {
        vault = vault.rebind(holder_pk, preimage_hash).unwrap();
    }

    let witness_script = vault.witness_script();
    let script_pubkey = vault.script_pubkey().unwrap();
    let cltv_height = vault.cltv_height();

    let mut tx_seed = Vec::new();
    tx_seed.extend_from_slice(b"seed-recovery-txid");
    tx_seed.extend_from_slice(&index.to_be_bytes());
    tx_seed.extend_from_slice(&vout.to_be_bytes());
    let outpoint = Outpoint {
        tx_hash: sha256(&tx_seed),
        vout,
    };

    let note_commitment = derive_note_commitment(seed, index);
    let nullifier = derive_nullifier(&note_commitment, &outpoint);

    let utxo = CandidateVaultUtxo {
        outpoint,
        value_sats: denomination_sats,
        script_pubkey,
        funding_height,
    };
    (utxo, witness_script, cltv_height, nullifier)
}

#[test]
fn total_local_file_loss_recovers_and_signs_unilateral_exits() {
    let seed = sha256(b"holder-master-seed-306-disaster-recovery");
    let quorum = quorum_pks();

    // Create 3 vaulted UTXOs across different indices, denominations, and CLTV grid steps:
    // - index 0, k = 0 (initial delay: funding_height + 26_208)
    // - index 3, k = 5 (re-bound 5 times: funding_height + 26_208 - 5 * 1_008)
    // - index 7, k = 23 (re-bound 23 times: funding_height + 26_208 - 23 * 1_008 = +3_024)
    let (u0, ws0, cltv0, nul0) = mint_vault_utxo(&seed, quorum, 0, 0, 100_000, FUNDING_HEIGHT, 0);
    let (u3, ws3, cltv3, nul3) =
        mint_vault_utxo(&seed, quorum, 3, 5, 1_000_000, FUNDING_HEIGHT + 50, 1);
    let (u7, ws7, cltv7, nul7) =
        mint_vault_utxo(&seed, quorum, 7, 23, 10_000_000, FUNDING_HEIGHT + 100, 2);

    // Every canonical vault witness_script at 3-byte block heights is exactly 219 bytes.
    assert_eq!(ws0.len(), 219);
    assert_eq!(ws3.len(), 219);
    assert_eq!(ws7.len(), 219);

    // Mix in an unrelated P2WSH UTXO belonging to someone else.
    let decoy = CandidateVaultUtxo {
        outpoint: Outpoint {
            tx_hash: sha256(b"unrelated-p2wsh"),
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: {
            let mut spk = vec![0x00, 0x20];
            spk.extend_from_slice(&sha256(b"not-our-witness-script"));
            spk
        },
        funding_height: FUNDING_HEIGHT,
    };

    // Total local file loss: retain ONLY `seed`, public `quorum`, and L1 `utxos`.
    let l1_utxos = vec![decoy, u7.clone(), u0.clone(), u3.clone()];

    let recovered = recover_vaults_from_seed(&seed, &quorum, &l1_utxos, 16).unwrap();
    assert_eq!(recovered.len(), 3, "must recover all 3 vaults and ignore decoy");

    let expected = [
        (0u32, 0u32, &u0, &ws0, cltv0, nul0),
        (3u32, 5u32, &u3, &ws3, cltv3, nul3),
        (7u32, 23u32, &u7, &ws7, cltv7, nul7),
    ];

    for (rec, (exp_idx, exp_k, exp_utxo, exp_ws, exp_cltv, exp_nul)) in
        recovered.iter().zip(expected.iter())
    {
        assert_eq!(rec.index, *exp_idx);
        assert_eq!(rec.cltv_step, *exp_k);
        assert_eq!(rec.witness_script.len(), 219);
        assert_eq!(rec.witness_script, **exp_ws);
        assert_eq!(rec.position.package.vault.cltv_height(), *exp_cltv);
        assert_eq!(
            rec.position.package.vault.cltv_height(),
            exp_utxo.funding_height + CLTV_INITIAL_DELAY - exp_k * CLTV_DECREMENT_STEP
        );
        assert_eq!(rec.position.package.nullifier, *exp_nul);
        assert_eq!(rec.position.package.vault_outpoint, exp_utxo.outpoint);
        assert_eq!(
            rec.position.payout_address,
            derive_payout_address(&seed, *exp_idx, Network::Mainnet)
        );
        assert_eq!(
            rec.position.anchor_address,
            derive_anchor_address(&seed, *exp_idx, Network::Mainnet)
        );

        let vault_state = VaultUtxoState {
            outpoint: exp_utxo.outpoint,
            value_sats: exp_utxo.value_sats,
            script_pubkey: exp_utxo.script_pubkey.clone(),
            spent: false,
        };
        let holder_secret = rec.holder_secret(&seed);
        assert_eq!(holder_secret, derive_holder_secret(&seed, *exp_idx));

        // Before CLTV maturity, unilateral exit must be refused.
        let early = build_signed_exit(&rec.position, &vault_state, &holder_secret, 2, *exp_cltv - 1);
        assert_eq!(early.unwrap_err(), ExitWalletError::ForceExit(ForceExitError::CltvNotMature));

        // At/after CLTV maturity, unilateral exit builds, signs, and passes full audit
        // (including BIP-143 strict-DER low-S ECDSA signature verification).
        let signed =
            build_signed_exit(&rec.position, &vault_state, &holder_secret, 2, *exp_cltv).unwrap();
        let audited = audit_signed_exit_with_fee_rate(&rec.position, &signed.raw, 2).unwrap();
        assert_eq!(audited.vault_outpoint, exp_utxo.outpoint);
        assert_eq!(audited.locktime, *exp_cltv);
        assert_eq!(audited.nullifier, *exp_nul);
        assert_eq!(audited.witness_script, **exp_ws);
    }
}

#[test]
fn wrong_seed_recovers_nothing() {
    let seed = sha256(b"real-seed");
    let wrong_seed = sha256(b"wrong-seed");
    let quorum = quorum_pks();

    let (u0, _, _, _) = mint_vault_utxo(&seed, quorum, 0, 0, 100_000, FUNDING_HEIGHT, 0);
    let recovered = recover_vaults_from_seed(&wrong_seed, &quorum, &[u0], 16).unwrap();
    assert!(recovered.is_empty());
}

#[test]
fn wrong_quorum_pks_recovers_nothing() {
    let seed = sha256(b"real-seed");
    let quorum = quorum_pks();
    let wrong_quorum = alt_quorum_pks();

    let (u0, _, _, _) = mint_vault_utxo(&seed, quorum, 1, 2, 100_000, FUNDING_HEIGHT, 0);
    let recovered = recover_vaults_from_seed(&seed, &wrong_quorum, &[u0], 16).unwrap();
    assert!(recovered.is_empty());
}

#[test]
fn non_matching_script_pubkey_and_non_p2wsh_ignored() {
    let seed = sha256(b"real-seed");
    let quorum = quorum_pks();

    let (mut bad_hash, _, _, _) = mint_vault_utxo(&seed, quorum, 0, 0, 100_000, FUNDING_HEIGHT, 0);
    bad_hash.script_pubkey[5] ^= 0xff; // flip 1 byte in P2WSH witness program

    let p2wpkh = CandidateVaultUtxo {
        outpoint: Outpoint {
            tx_hash: sha256(b"p2wpkh"),
            vout: 0,
        },
        value_sats: 100_000,
        script_pubkey: vec![0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
        funding_height: FUNDING_HEIGHT,
    };

    let (mut bad_denom, _, _, _) = mint_vault_utxo(&seed, quorum, 0, 0, 100_000, FUNDING_HEIGHT, 1);
    bad_denom.value_sats = 123_456; // not a valid fixed denomination

    let recovered =
        recover_vaults_from_seed(&seed, &quorum, &[bad_hash, p2wpkh, bad_denom], 16).unwrap();
    assert!(recovered.is_empty());
}

#[test]
fn rejects_degenerate_and_off_curve_quorum_pks_and_excessive_max_index() {
    let seed = sha256(b"real-seed");
    let quorum = quorum_pks();

    let dup_quorum = [quorum[0], quorum[0], quorum[2]];
    let err = recover_vaults_from_seed(&seed, &dup_quorum, &[], 4).unwrap_err();
    assert_eq!(err, ExitWalletError::ForceExit(ForceExitError::DegenerateQuorum));

    let mut bad_pk = quorum[0];
    bad_pk[0] = 0x04; // invalid compressed prefix
    let bad_quorum = [bad_pk, quorum[1], quorum[2]];
    let err = recover_vaults_from_seed(&seed, &bad_quorum, &[], 4).unwrap_err();
    assert_eq!(err, ExitWalletError::InvalidPubkey("operator pubkey"));

    let err =
        recover_vaults_from_seed(&seed, &quorum, &[], MAX_SEED_SCAN_INDEX + 1).unwrap_err();
    assert_eq!(err, ExitWalletError::ForceExit(ForceExitError::CountTooLarge));

    // Verify CLTV_GRID_STEPS is 25 and network-parameterized recovery works on Regtest.
    assert_eq!(CLTV_GRID_STEPS, 25);
    let (u0, _, _, _) = mint_vault_utxo(&seed, quorum, 2, 0, 10_000, FUNDING_HEIGHT, 0);
    let rec =
        recover_vaults_from_seed_on_network(&seed, &quorum, &[u0], 4, Network::Regtest).unwrap();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].position.expected_network, Network::Regtest);
}
