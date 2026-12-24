//! Integration tests for pure BTC-only PQSB-SegWit spends (`spend-btc`, #65).

use mastercoin_pqsb::template::count_op_return_outputs;
use mastercoin_pqsb::{
    build_btc_template, finalize_segwit_btc_spend, grind_segwit_transaction,
    validate_btc_recipient_address, validate_mainnet_btc_spend, verify_segwit_spend,
    BtcTemplateArgs, MainnetSpendRequest, OneTimeLock, PqsbParams, SecurityProfile,
    SegwitKeyMaterial, SegwitProver, ThresholdSchedule, MAINNET_CONFIRMATION_PHRASE,
};
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

const MTP: u32 = 1_796_000_000;

#[test]
fn pure_btc_pqsb_rehearsal_end_to_end_p2wpkh_and_zero_op_return() {
    let seed = [0x42u8; 32];
    let keys = SegwitKeyMaterial::from_seed_105(&seed, Network::Testnet).unwrap();
    let schedule = ThresholdSchedule::rehearsal_56();
    let prover = SegwitProver::new(keys, schedule).unwrap();
    let pub_lock = prover.public_lock().unwrap();

    // Signet / Testnet Bech32 P2WPKH recipient (pure BTC — not restricted to P2PKH/P2SH).
    let recipient_spk = validate_btc_recipient_address(
        "tb1q3m8fa9zgkvwyh6lvzmc6zr0ehgslzggwacftgh",
        Network::Testnet,
    )
    .expect("valid signet/testnet P2WPKH address");

    let template = build_btc_template(
        &BtcTemplateArgs {
            lock_prevout: OutPoint {
                txid: [0x11; 32],
                vout: 0,
            },
            wrapper: pub_lock.wrapper.clone(),
            recipient_script_pubkey: recipient_spk.clone(),
            recipient_value_sats: 6_500,
            change: None,
        },
        MTP,
    )
    .expect("build pure BTC template");

    assert_eq!(count_op_return_outputs(&template), 0);
    assert_eq!(template.outputs.len(), 1);
    assert_eq!(template.outputs[0].script_pubkey, recipient_spk);
    assert_eq!(template.outputs[0].value, 6_500);

    let hit = grind_segwit_transaction(
        &template,
        0,
        &pub_lock.witness_script,
        10_000,
        &prover,
        MTP,
        100_000,
    )
    .expect("rehearsal56 grind should find hit");

    let mut lock = OneTimeLock::new(PqsbParams::new(SecurityProfile::Bits80, Network::Testnet).unwrap());
    let witness = prover
        .prove_and_assemble_with_lock(&mut lock, &hit.digests)
        .expect("prove witness");
    assert!(verify_segwit_spend(&pub_lock, &hit.digests, &witness).unwrap());

    let tx = finalize_segwit_btc_spend(&hit, &witness, &pub_lock.witness_script)
        .expect("finalize pure BTC spend");
    assert_eq!(count_op_return_outputs(&tx), 0);
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(tx.inputs.len(), 1);
    assert_eq!(tx.inputs[0].witness.len(), 45); // 44 witness items + witnessScript
}

#[test]
fn mainnet_btc_guard_enforces_safety_and_accepts_bech32_p2sh_p2tr() {
    let p2sh_spk = validate_btc_recipient_address(
        "33STxtCwHspqCu1nNyjGQKxmxaHH9mut9q",
        Network::Mainnet,
    )
    .expect("valid mainnet P2SH");
    let p2tr_spk = validate_btc_recipient_address(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        Network::Mainnet,
    )
    .expect("valid mainnet P2TR");

    // Cross-network Signet address MUST fail on Mainnet.
    assert!(validate_btc_recipient_address(
        "tb1q3m8fa9zgkvwyh6lvzmc6zr0ehgslzggwacftgh",
        Network::Mainnet
    )
    .is_err());

    let schedule = ThresholdSchedule::from_profile(SecurityProfile::Bits80);

    // Refused without --enable-mainnet.
    let mut req = MainnetSpendRequest {
        network: Network::Mainnet,
        schedule,
        enable_mainnet: false,
        confirmation: Some(MAINNET_CONFIRMATION_PHRASE),
        recipient_script_pubkey: &p2sh_spk,
        change_script_pubkey: None,
        lock_script_pubkey: None,
        omni_payload: None,
        prev_sats: 10_000,
        recipient_sats: 6_500,
        change_sats: 0,
        max_trials: Some(10_000_000_000),
        accept_undersized_max_trials: false,
        mtp: Some(MTP),
    };
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());

    // Valid bits80 mainnet pure BTC spend to P2SH succeeds.
    req.enable_mainnet = true;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_ok());

    // Valid bits80 mainnet pure BTC spend to P2TR also succeeds.
    req.recipient_script_pubkey = &p2tr_spk;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_ok());

    // Refused if fee is below vsize floor (~1,240 sats).
    req.recipient_sats = 9_500;
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());

    // Refused if rehearsal profile is passed on mainnet.
    req.recipient_sats = 6_500;
    req.schedule = ThresholdSchedule::rehearsal_56();
    assert!(validate_mainnet_btc_spend(&req, Some(true)).is_err());
}
