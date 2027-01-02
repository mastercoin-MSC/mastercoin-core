//! Executable deterministic test vectors & adversarial failure-mode suite for
//! the #306 unilateral quorum-death exit gate spec
//! (`doc/mastercoin/design/QUORUM-DEATH-EXIT-306-GATE-SPEC.md`) plus
//! Attack Card #8 (all-parties-dead swap-lock unilateral exit walk).
//!
//! Covers: TV-1, TV-2, TV-4, TV-5, FM-1, FM-2, FM-4, FM-5, FM-6, FM-7, FM-8,
//! and Attack Card #8 without requiring a live bitcoind process.

use std::collections::BTreeMap;

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::exit_wallet::{
    build_unsigned_exit, parse_unsigned_exit_raw, ExitPosition, ExitWalletError, VaultUtxoState,
    MIN_PAYOUT_SATS,
};
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{asset_generator, mul_g_ct, point_add, scalar_mul_ct, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::spent_registry::{
    prove_canonical_nullifier, prove_vault_value_opening, vault_value_proof_context, SpentError,
};
use mastercoin_shielded::swap_lock::{
    complete_adaptor_balance_sig, prove_transfer_m2_adaptor, ShieldedAdaptorLockM2,
};
use mastercoin_shielded::triptych::compute_triptych_nullifier;
use mastercoin_shielded::vault_tx::{
    build_cooperative_rotation_tx, build_cpfp_exit_bump_tx, FundingUtxo,
};
use mastercoin_tx::SecretKey;
use mastercoin_wire::address::Address;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::hex;
use mastercoin_wire::script::p2wpkh_script_pubkey;
use mastercoin_wire::tx::{write_compact_size, OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 873_936;
const DENOM: u64 = 100_000;
const MIN_CONFS: u32 = 6;

fn holder_sk_bytes() -> [u8; 32] {
    sha256(b"qde-306-vectors-holder-secret")
}

fn holder_key(net: Network) -> SecretKey {
    SecretKey::from_bytes(holder_sk_bytes(), net).unwrap()
}

fn op_secrets() -> [[u8; 32]; 3] {
    [
        sha256(b"qde-306-vectors-op1"),
        sha256(b"qde-306-vectors-op2"),
        sha256(b"qde-306-vectors-op3"),
    ]
}

fn op_pubkeys(net: Network) -> [[u8; 33]; 3] {
    let s = op_secrets();
    [
        SecretKey::from_bytes(s[0], net).unwrap().compressed_pubkey(),
        SecretKey::from_bytes(s[1], net).unwrap().compressed_pubkey(),
        SecretKey::from_bytes(s[2], net).unwrap().compressed_pubkey(),
    ]
}

fn make_hex33(s: &str) -> [u8; 33] {
    let b = hex::decode(s).unwrap();
    let mut out = [0u8; 33];
    out.copy_from_slice(&b);
    out
}

fn make_hex32(s: &str) -> [u8; 32] {
    let b = hex::decode(s).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    out
}

fn tv1_vault() -> VaultDescriptor {
    let holder_pk =
        make_hex33("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let ops = [
        make_hex33("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"),
        make_hex33("02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"),
        make_hex33("03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb"),
    ];
    let preimage =
        make_hex32("4242424242424242424242424242424242424242424242424242424242424242");
    let preimage_hash = sha256(&preimage);
    let vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        DENOM,
        holder_pk,
        ops,
        FUNDING_HEIGHT,
        preimage_hash,
    )
    .unwrap();
    assert_eq!(vault.cltv_height(), 900_144);
    vault
}

fn make_pkg(label: &[u8], denom: u64, net: Network) -> ExitPackage {
    let preimage = sha256(label);
    let holder_pk = holder_key(net).compressed_pubkey();
    let vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        denom,
        holder_pk,
        op_pubkeys(net),
        FUNDING_HEIGHT,
        sha256(&preimage),
    )
    .unwrap();
    let mut seed = label.to_vec();
    seed.extend_from_slice(b"/op");
    let op = Outpoint {
        tx_hash: sha256(&seed),
        vout: 0,
    };
    let mut note = [0u8; 33];
    note[0] = 0x02;
    seed.extend_from_slice(b"/note");
    note[1..].copy_from_slice(&sha256(&seed));
    let nf = derive_nullifier(&note, &op);
    ExitPackage::new(op, vault, preimage, nf, note).unwrap()
}

fn coinbase_tx(height: u32, spk: Vec<u8>) -> Transaction {
    let mut ss = vec![0x03];
    ss.extend_from_slice(&height.to_le_bytes()[..3]);
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: [0u8; 32],
                vout: 0xFFFF_FFFF,
            },
            script_sig: ss,
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 5_000_000_000,
            script_pubkey: spk,
        }],
        lock_time: 0,
    }
}

fn make_raw_block(prev: [u8; 32], txs: &[Transaction], nonce: u32) -> Vec<u8> {
    let txids: Vec<[u8; 32]> = txs.iter().map(|t| t.txid_bytes()).collect();
    let header = BlockHeader {
        version: 1,
        prev_block_hash: prev,
        merkle_root: merkle_root(&txids),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce,
    };
    let mut raw = header.serialize().to_vec();
    write_compact_size(&mut raw, txs.len());
    for t in txs {
        raw.extend_from_slice(&t.serialize());
    }
    raw
}

#[derive(Default)]
struct FakeChain {
    blocks: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
}

impl FakeChain {
    fn append(&mut self, txs: &[Transaction], nonce: u32, cb_spk: Vec<u8>) -> (u32, [u8; 32]) {
        let height = self.blocks.keys().max().map(|h| h + 1).unwrap_or(0);
        let prev = if height == 0 {
            [0u8; 32]
        } else {
            self.blocks[&(height - 1)].0
        };
        let mut all = vec![coinbase_tx(height, cb_spk)];
        all.extend_from_slice(txs);
        let raw = make_raw_block(prev, &all, nonce);
        let hash = parse_block(&raw).unwrap().block_hash;
        self.blocks.insert(height, (hash, raw));
        (height, hash)
    }
}

impl ConfirmedChainView for FakeChain {
    fn tip_height(&self) -> Result<u32, String> {
        Ok(*self.blocks.keys().max().unwrap_or(&0))
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        Ok(self.blocks.get(&height).map(|(h, _)| *h))
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .blocks
            .values()
            .find(|(h, _)| h == block_hash)
            .map(|(_, r)| r.clone()))
    }
}

fn p2wpkh_spk(pk: &[u8; 33]) -> Vec<u8> {
    p2wpkh_script_pubkey(&hash160(pk))
}

#[test]
fn tv1_canonical_v2_witness_script_and_p2wsh_exact() {
    let vault = tv1_vault();
    let ws = vault.witness_script();
    let expected_ws = "63210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad522102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f92103774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb53ae670330bc0db175a820425ed4e4a36b30ea21b90e21c712c649e8214c29b7eaf68089d1039c6e55384c88210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac68";
    assert_eq!(ws.len(), 219);
    assert_eq!(hex::encode(&ws), expected_ws);
    assert_eq!(
        hex::encode(&sha256(&ws)),
        "7f32194b4139afb5e15edc61dca59703f307f7cfd6035e6f04318517940f81f0"
    );
    let spk = vault.script_pubkey().unwrap();
    assert_eq!(spk.len(), 34);
    assert_eq!(
        hex::encode(&spk),
        "00207f32194b4139afb5e15edc61dca59703f307f7cfd6035e6f04318517940f81f0"
    );
}

#[test]
fn tv2_mcex_opreturn_wire_format_exact() {
    let nf = make_hex32("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let expected = "6a244d434558aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spk = hex::decode(expected).unwrap();
    assert_eq!(spk.len(), 38);
    assert_eq!(parse_mcex_opreturn(&spk), Some(nf));

    // Non-minimal OP_PUSHDATA1 encoding must be rejected.
    let mut non_minimal = vec![0x6a, 0x4c, 0x24];
    non_minimal.extend_from_slice(b"MCEX");
    non_minimal.extend_from_slice(&nf);
    assert_eq!(parse_mcex_opreturn(&non_minimal), None);
}

#[test]
fn tv4_non_minimal_cscriptnum_rejected() {
    let vault = tv1_vault();
    let spk = vault.script_pubkey().unwrap();
    let mut tampered = hex::encode(&vault.witness_script());
    assert!(tampered.contains("670330bc0db1"));
    tampered = tampered.replace("670330bc0db1", "670430bc0d00b1");
    let tampered_bytes = hex::decode(&tampered).unwrap();
    assert_ne!(tampered_bytes, vault.witness_script());
    assert!(wallet_verify_vault(&vault, &spk, &tampered_bytes).is_err());
}

#[test]
fn tv5_operator_order_tamper_rejected() {
    let vault = tv1_vault();
    let spk = vault.script_pubkey().unwrap();
    let swapped_ops = [
        vault.operator_pubkeys()[1],
        vault.operator_pubkeys()[0],
        vault.operator_pubkeys()[2],
    ];
    let tampered_vault = VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        DENOM,
        *vault.holder_pubkey(),
        swapped_ops,
        FUNDING_HEIGHT,
        *vault.exit_preimage_hash(),
    )
    .unwrap();
    assert_ne!(tampered_vault.script_pubkey().unwrap(), spk);
    assert!(wallet_verify_vault(&tampered_vault, &spk, &tampered_vault.witness_script()).is_err());
    assert!(wallet_verify_vault(&vault, &spk, &tampered_vault.witness_script()).is_err());
}

#[test]
fn fm1_sequence_must_be_exit_sequence_rbf_verbatim() {
    assert_eq!(EXIT_SEQUENCE, 0xFFFF_FFFD);
    let net = Network::Regtest;
    let pkg = make_pkg(b"qde-fm1", DENOM, net);
    let pk = holder_key(net).compressed_pubkey();
    let spk = p2wpkh_spk(&pk);
    let addr = Address::p2wpkh_from_pubkey(&pk, net);
    let pos = ExitPosition::new(pkg.clone(), addr.clone(), addr, net).unwrap();
    let state = VaultUtxoState {
        outpoint: pkg.vault_outpoint,
        value_sats: DENOM,
        script_pubkey: pkg.vault.script_pubkey().unwrap(),
        spent: false,
    };

    let unsigned = build_unsigned_exit(&pos, &state, 2, pkg.vault.cltv_height()).unwrap();
    let signed = build_and_serialize_exit(
        &pkg,
        &holder_sk_bytes(),
        2,
        pkg.vault.cltv_height(),
        &spk,
        &spk,
    )
    .unwrap();
    let desc = build_unilateral_exit(&pkg, 2, pkg.vault.cltv_height()).unwrap();

    for bad_seq in [0xFFFF_FFFEu32, 0xFFFF_FFFFu32, 0x0000_0000u32] {
        let mut bad_desc = desc.clone();
        bad_desc.sequence = bad_seq;
        assert_eq!(
            validate_exit_tx(&bad_desc, &pkg),
            Err(ExitL1Error::SequenceMismatch)
        );

        let mut bad_signed = signed.tx.clone();
        bad_signed.inputs[0].sequence = bad_seq;
        assert!(matches!(
            parse_exit_transaction(&bad_signed),
            Err(ExitL1Error::NotAnExitTx(_))
        ));

        let mut bad_unsigned = unsigned.tx.clone();
        bad_unsigned.inputs[0].sequence = bad_seq;
        assert!(matches!(
            parse_unsigned_exit_raw(&bad_unsigned.serialize()),
            Err(ExitWalletError::NotAnExitTx(_))
        ));
    }
}

#[test]
fn fm2_minimalif_selector_and_branch_classification() {
    let net = Network::Regtest;
    let pkg = make_pkg(b"qde-fm2", DENOM, net);
    let spk = p2wpkh_spk(&holder_key(net).compressed_pubkey());
    let ser = build_and_serialize_exit(
        &pkg,
        &holder_sk_bytes(),
        2,
        pkg.vault.cltv_height(),
        &spk,
        &spk,
    )
    .unwrap();

    // Canonical empty vector [] -> UnilateralExit.
    assert_eq!(
        classify_vault_spend(&ser.tx.inputs[0]),
        VaultSpendBranch::UnilateralExit
    );
    assert!(parse_exit_transaction(&ser.tx).is_ok());

    // Non-minimal [0x00] -> refused by MINIMALIF parser, yet classify_vault_spend
    // uses consensus script_bool(false) -> UnilateralExit so a miner-included
    // non-minimal false selector can never evade nullifier retirement.
    let mut non_minimal = ser.tx.clone();
    non_minimal.inputs[0].witness[2] = vec![0x00];
    assert_eq!(
        classify_vault_spend(&non_minimal.inputs[0]),
        VaultSpendBranch::UnilateralExit
    );
    assert!(parse_exit_transaction(&non_minimal).is_err());

    // Cooperative [0x01] -> rejected by parse_exit_transaction and never UnilateralExit.
    let mut sig_like = vec![0x30; 70];
    sig_like.push(SIGHASH_ALL);
    let mut coop_shape = ser.tx.clone();
    coop_shape.inputs[0].witness = vec![
        vec![],
        sig_like.clone(),
        sig_like.clone(),
        sig_like,
        vec![0x01],
        pkg.vault.witness_script(),
    ];
    assert_eq!(
        classify_vault_spend(&coop_shape.inputs[0]),
        VaultSpendBranch::Cooperative
    );
    assert!(parse_exit_transaction(&coop_shape).is_err());
}

#[test]
fn fm4_degenerate_and_off_curve_quorum_rejected() {
    let net = Network::Regtest;
    let holder_pk = holder_key(net).compressed_pubkey();
    let ops = op_pubkeys(net);
    let h = sha256(b"qde-fm4-preimage");

    // Duplicate operator key.
    assert_eq!(
        VaultDescriptor::new(
            VaultOuterForm::P2wsh,
            DENOM,
            holder_pk,
            [ops[0], ops[0], ops[2]],
            FUNDING_HEIGHT,
            h,
        ),
        Err(ForceExitError::DegenerateQuorum)
    );
    // Holder reused as operator key.
    assert_eq!(
        VaultDescriptor::new(
            VaultOuterForm::P2wsh,
            DENOM,
            holder_pk,
            [holder_pk, ops[1], ops[2]],
            FUNDING_HEIGHT,
            h,
        ),
        Err(ForceExitError::DegenerateQuorum)
    );
    // Off-curve compressed pubkey (0x02 || 0^32 is not on secp256k1).
    let mut off_curve = [0u8; 33];
    off_curve[0] = 0x02;
    assert_eq!(
        VaultDescriptor::new(
            VaultOuterForm::P2wsh,
            DENOM,
            off_curve,
            ops,
            FUNDING_HEIGHT,
            h,
        ),
        Err(ForceExitError::InvalidPubkey)
    );
}

#[test]
fn fm5_bad_preimage_rejected() {
    let net = Network::Regtest;
    let pkg = make_pkg(b"qde-fm5", DENOM, net);
    let bad_preimage = [0x99u8; 32];
    assert_eq!(
        ExitPackage::new(
            pkg.vault_outpoint,
            pkg.vault.clone(),
            bad_preimage,
            pkg.nullifier,
            pkg.note_commitment,
        ),
        Err(ForceExitError::BadPreimage)
    );
    let mut bad_pkg = pkg.clone();
    bad_pkg.preimage = bad_preimage;
    let desc = build_unilateral_exit(&pkg, 2, pkg.vault.cltv_height()).unwrap();
    assert_eq!(
        validate_exit_tx(&desc, &bad_pkg),
        Err(ExitL1Error::ForceExit(ForceExitError::BadPreimage))
    );
}

#[test]
fn fm6_branch_classification_ignores_missing_or_corrupted_mcex_and_protects_coop_rotation() {
    let net = Network::Regtest;
    let pkg = make_pkg(b"qde-fm6", DENOM, net);
    let pk = holder_key(net).compressed_pubkey();
    let spk = p2wpkh_spk(&pk);
    let mut reg = BindingRegistry::new(2);
    reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, DENOM)
        .unwrap();

    // (a) Unilateral OP_ELSE exit with MCEX OP_RETURN stripped completely.
    let mut no_mcex = build_and_serialize_exit(
        &pkg,
        &holder_sk_bytes(),
        2,
        pkg.vault.cltv_height(),
        &spk,
        &spk,
    )
    .unwrap()
    .tx;
    no_mcex.outputs.remove(1);

    // (b) Cooperative OP_IF rotation carrying a spoofed valid MCEX OP_RETURN.
    let op_sks = op_secrets();
    let new_holder_pk = SecretKey::from_bytes(sha256(b"qde-fm6-new-holder"), net)
        .unwrap()
        .compressed_pubkey();
    let mut rot = build_cooperative_rotation_tx(
        pkg.vault_outpoint,
        &pkg.vault,
        &holder_sk_bytes(),
        [&op_sks[0], &op_sks[1]],
        new_holder_pk,
        sha256(b"qde-fm6-new-preimage"),
        pkg.note_commitment,
        FundingUtxo {
            outpoint: Outpoint {
                tx_hash: sha256(b"qde-fm6-fee"),
                vout: 0,
            },
            value_sats: 50_000,
        },
        &holder_sk_bytes(),
        2,
        net,
    )
    .unwrap()
    .tx;
    let mut spoof_mcex = vec![0x6a, 0x24];
    spoof_mcex.extend_from_slice(EXIT_MARKER);
    spoof_mcex.extend_from_slice(&pkg.nullifier);
    rot.outputs.push(TxOut {
        value: 0,
        script_pubkey: spoof_mcex,
    });

    let mut chain = FakeChain::default();
    chain.append(&[], 1, spk.clone());
    let (h_unilat, _) = chain.append(&[no_mcex], 2, spk.clone());
    let (h_coop, _) = chain.append(&[rot], 3, spk.clone());
    for n in 4..=10 {
        chain.append(&[], n, spk.clone());
    }

    let raw_unilat = chain
        .raw_block(&chain.block_hash_at_height(h_unilat).unwrap().unwrap())
        .unwrap()
        .unwrap();
    let scan_unilat = scan_confirmed_block(&chain, h_unilat, &raw_unilat, &reg, MIN_CONFS).unwrap();
    assert_eq!(scan_unilat.exits.len(), 1);
    assert_eq!(scan_unilat.exits[0].evidence.nullifier, pkg.nullifier);

    let raw_coop = chain
        .raw_block(&chain.block_hash_at_height(h_coop).unwrap().unwrap())
        .unwrap()
        .unwrap();
    let scan_coop = scan_confirmed_block(&chain, h_coop, &raw_coop, &reg, MIN_CONFS).unwrap();
    assert!(scan_coop.exits.is_empty());
    assert_eq!(scan_coop.ignored.len(), 1);
    assert_eq!(scan_coop.ignored[0].reason, IgnoredReason::CooperativeSpend);
}

#[test]
fn fm7_fee_spike_floor_rbf_and_500_sat_vb_cpfp_recovery() {
    let net = Network::Regtest;
    let pkg = make_pkg(b"qde-fm7", DENOM, net);
    let pk = holder_key(net).compressed_pubkey();
    let spk = p2wpkh_spk(&pk);
    let addr = Address::p2wpkh_from_pubkey(&pk, net);
    let pos = ExitPosition::new(pkg.clone(), addr.clone(), addr, net).unwrap();
    let state = VaultUtxoState {
        outpoint: pkg.vault_outpoint,
        value_sats: DENOM,
        script_pubkey: pkg.vault.script_pubkey().unwrap(),
        spent: false,
    };

    // 360 sat/vB leaves 2,880 sats < MIN_PAYOUT_SATS (5,460) -> FeeEatsPayoutFloor.
    assert!(matches!(
        build_unsigned_exit(&pos, &state, 360, pkg.vault.cltv_height()),
        Err(ExitWalletError::FeeEatsPayoutFloor {
            floor_sats: MIN_PAYOUT_SATS,
            ..
        })
    ));
    // 500 sat/vB exceeds the 100k vault outright -> ForceExit(ZeroAmount).
    assert!(matches!(
        build_unsigned_exit(&pos, &state, 500, pkg.vault.cltv_height()),
        Err(ExitWalletError::ForceExit(ForceExitError::ZeroAmount))
    ));

    // Direct BIP-125 RBF replacement while above MIN_PAYOUT_SATS succeeds.
    let low = build_and_serialize_exit(
        &pkg,
        &holder_sk_bytes(),
        2,
        pkg.vault.cltv_height(),
        &spk,
        &spk,
    )
    .unwrap();
    let high = build_and_serialize_exit(
        &pkg,
        &holder_sk_bytes(),
        10,
        pkg.vault.cltv_height(),
        &spk,
        &spk,
    )
    .unwrap();
    assert_ne!(low.txid_hex, high.txid_hex);
    assert_eq!(low.tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert_eq!(high.tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert!(high.fee_sats > low.fee_sats);
    assert!(high.payout_sats >= MIN_PAYOUT_SATS);

    // CPFP child lifts effective package feerate to >= 500 sat/vB and keeps payout intact.
    let fee_secret = sha256(b"qde-fm7-fee-secret");
    let fee_spk = p2wpkh_spk(&SecretKey::from_bytes(fee_secret, net).unwrap().compressed_pubkey());
    let bump = build_cpfp_exit_bump_tx(
        &low,
        &holder_sk_bytes(),
        FundingUtxo {
            outpoint: Outpoint {
                tx_hash: sha256(b"qde-fm7-fee-utxo"),
                vout: 0,
            },
            value_sats: 300_000,
        },
        &fee_secret,
        &fee_spk,
        500,
        net,
    )
    .unwrap();
    assert!(bump.effective_fee_rate_sat_per_vb >= 500);
    assert!(low.payout_sats >= MIN_PAYOUT_SATS);
    assert!(bump.tx.inputs.iter().all(|inp| inp.sequence == EXIT_SEQUENCE));
}

#[test]
fn fm8_rotated_vault_supersedes_stale_pre_rotation_escape_and_allows_active_exit() {
    let net = Network::Regtest;
    let pkg = make_pkg(b"qde-fm8", DENOM, net);
    let old_holder_pk = holder_key(net).compressed_pubkey();
    let new_holder_sk = sha256(b"qde-fm8-new-holder");
    let new_holder_pk = SecretKey::from_bytes(new_holder_sk, net)
        .unwrap()
        .compressed_pubkey();
    let new_preimage = sha256(b"qde-fm8-new-preimage");
    let op_sks = op_secrets();

    let rot = build_cooperative_rotation_tx(
        pkg.vault_outpoint,
        &pkg.vault,
        &holder_sk_bytes(),
        [&op_sks[0], &op_sks[1]],
        new_holder_pk,
        new_preimage,
        pkg.note_commitment,
        FundingUtxo {
            outpoint: Outpoint {
                tx_hash: sha256(b"qde-fm8-fee"),
                vout: 0,
            },
            value_sats: 50_000,
        },
        &holder_sk_bytes(),
        2,
        net,
    )
    .unwrap();
    assert_eq!(rot.new_vault.cltv_height(), pkg.vault.cltv_height() - CLTV_DECREMENT_STEP);
    assert_eq!(rot.new_vault.cltv_height(), FUNDING_HEIGHT + CLTV_INITIAL_DELAY - CLTV_DECREMENT_STEP);

    let mut reg = BindingRegistry::new(2);
    reg.bind_vault(&pkg.note_commitment, &pkg.vault_outpoint, &pkg.vault)
        .unwrap();
    let ledger = ExitLedger::new();
    reg.rotate(
        &pkg.note_commitment,
        &pkg.vault_outpoint,
        &pkg.vault,
        &rot.new_outpoint,
        &rot.new_vault,
        &new_holder_pk,
        &old_holder_pk,
        &ledger,
    )
    .unwrap();
    assert_eq!(reg.bound_note_for_vault(&pkg.vault_outpoint), None);
    assert_eq!(
        reg.bound_note_for_vault(&rot.new_outpoint),
        Some(pkg.note_commitment)
    );

    let spk = p2wpkh_spk(&new_holder_pk);
    // Old holder cannot unilaterally exit the rotated vault.
    assert!(build_and_serialize_exit(
        &rot.new_exit_package,
        &holder_sk_bytes(),
        2,
        rot.new_vault.cltv_height(),
        &spk,
        &spk,
    )
    .is_err());
    // New holder exits unilaterally at the decremented CLTV height.
    let active_exit = build_and_serialize_exit(
        &rot.new_exit_package,
        &new_holder_sk,
        2,
        rot.new_vault.cltv_height(),
        &spk,
        &spk,
    )
    .unwrap();
    assert_eq!(active_exit.tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert_eq!(active_exit.tx.lock_time, rot.new_vault.cltv_height());
}

#[test]
fn attack_card_8_all_parties_dead_swap_lock_unilateral_exit_walk() {
    let net = Network::Regtest;
    let pool_id = sha256(b"ac8-all-parties-dead-pool");
    let allowed = vec![0u32, 1u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let ops = op_pubkeys(net);

    let note_sks: [Scalar; 4] = std::array::from_fn(|i| {
        Scalar::from_be_bytes_mod_n(&sha256(&[b"ac8-note-sk-".as_slice(), &[i as u8]].concat()))
    });
    let blindings: [Scalar; 4] = std::array::from_fn(|i| {
        Scalar::from_be_bytes_mod_n(&sha256(&[b"ac8-blind-".as_slice(), &[i as u8]].concat()))
    });
    let mut cms = [[0u8; 33]; 4];
    let mut pkgs = Vec::with_capacity(4);
    for i in 0..4usize {
        let cm = point_add(
            scalar_mul_ct(Scalar::from_u64(DENOM), asset_generator(0)),
            mul_g_ct(blindings[i]),
        )
        .to_bytes();
        let pk = mul_g_ct(note_sks[i]).to_bytes();
        cms[i] = cm;
        let h_pk = SecretKey::from_bytes(
            sha256(&[b"ac8-holder-".as_slice(), &[i as u8]].concat()),
            net,
        )
        .unwrap()
        .compressed_pubkey();
        let pre = sha256(&[b"ac8-pre-".as_slice(), &[i as u8]].concat());
        let vault = VaultDescriptor::new(
            VaultOuterForm::P2wsh,
            DENOM,
            h_pk,
            ops,
            FUNDING_HEIGHT,
            sha256(&pre),
        )
        .unwrap();
        let op = Outpoint {
            tx_hash: sha256(&[b"ac8-op-".as_slice(), &[i as u8]].concat()),
            vout: 0,
        };
        let (j, pin_proof) = prove_canonical_nullifier(note_sks[i], &cm);
        let ctx = vault_value_proof_context(&pool_id, 2, &op.tx_hash, op.vout, DENOM, &cm, &pk, &j);
        let vproof = prove_vault_value_opening(blindings[i], &ctx);
        pool.peg_in_vault_backed(
            cm,
            pk,
            vec![0xCC; 16],
            op,
            vault.clone(),
            2,
            j,
            &pin_proof,
            &vproof,
        )
        .unwrap();
        let nf = derive_nullifier(&cm, &op);
        pkgs.push(ExitPackage::new(op, vault, pre, nf, cm).unwrap());
    }

    // Lock note 0 in an adaptor swap; counterparty & all 3 operators vanish.
    let ring_pts = pool.ring_points().unwrap();
    let t_secret = Scalar::from_be_bytes_mod_n(&sha256(b"ac8-t-secret"));
    let t_point = mul_g_ct(t_secret);
    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: DENOM,
        asset_id: 0,
        blinding: blindings[0],
        note_sk: note_sks[0],
    };
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness.clone()],
        &[BlindedOutputSpecM2 {
            amount: DENOM,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"ac8-claim-pk"))).to_bytes(),
            envelope_bytes: vec![0x11; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_point,
    )
    .unwrap();
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: DENOM,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"ac8-refund-pk"))).to_bytes(),
            envelope_bytes: vec![0x22; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let lock = ShieldedAdaptorLockM2::new(&ring_pts, t_point.to_bytes(), 1, presig.clone(), claim_tx, refund_tx).unwrap();
    let completed = complete_adaptor_balance_sig(&presig, &t_secret.to_be_bytes(), &t_point.to_bytes()).unwrap();
    let swap_id = pool.lock_adaptor_swap(&lock.serialize()).unwrap();

    // Holder exits unilaterally on L1 with zero operators or counterparty.
    let h0_sk = sha256(&[b"ac8-holder-".as_slice(), &[0u8]].concat());
    let h0_spk = p2wpkh_spk(pkgs[0].vault.holder_pubkey());
    let ser = build_and_serialize_exit(
        &pkgs[0],
        &h0_sk,
        2,
        pkgs[0].vault.cltv_height(),
        &h0_spk,
        &h0_spk,
    )
    .unwrap();
    assert_eq!(ser.tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert!(ser.payout_sats >= MIN_PAYOUT_SATS);

    let mut chain = FakeChain::default();
    chain.append(&[], 1, h0_spk.clone());
    let (h_exit, _) = chain.append(&[ser.tx], 2, h0_spk.clone());
    for n in 3..=9 {
        chain.append(&[], n, h0_spk.clone());
    }
    let scanned = scan_block_at_height(&chain, h_exit, &pool.exit_registry, MIN_CONFS)
        .unwrap()
        .exits[0]
        .clone();

    assert_eq!(pool.import_confirmed_l1_exit(&scanned.evidence), Ok(true));
    let j0 = compute_triptych_nullifier(note_sks[0]).to_bytes();
    assert_eq!(
        pool.spent_registry().check_pool_nullifier(&j0),
        Err(SpentError::CanonicalNullifierSpent)
    );
    assert_eq!(
        pool.spent_registry().check_exit(&cms[0], &pkgs[0].nullifier),
        Err(SpentError::NoteSpent)
    );
    // Doomed swap is purged: neither claim nor refund can mint duplicate notes.
    assert!(pool.claim_adaptor_swap(&swap_id, completed).is_err());
    assert!(pool.refund_adaptor_swap(&swap_id).is_err());
    // Second L1 exit import is refused.
    assert!(pool.import_confirmed_l1_exit(&scanned.evidence).is_err());
}
