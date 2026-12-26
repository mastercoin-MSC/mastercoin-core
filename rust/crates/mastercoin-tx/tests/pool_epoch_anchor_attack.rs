//! Functional and `SECURITY-CHECKLIST.md` Rule A / Rule B adversarial attack tests for
//! 48-byte pool-bound `MSC1` BIP-125 RBF epoch anchors (`~169 vB` P2WPKH / `170 vB` P2TR)
//! and zero-block-storage SPV block-header + Merkle inclusion verification (`Slice FL-E2E-1`).

use mastercoin_tx::{
    audit_tx_quantum_exposure, bip143_p2wpkh_sighash, build_pool_checkpoint_tx_rbf,
    checkpoint_pool_tag, compact_bits_to_target_be, decode_pool_checkpoint_opreturn_script,
    pool_checkpoint_opreturn_script, verify_ecdsa_der, verify_spv_pool_anchor,
    BuildPoolAnchorRequest, MerkleProofStep, QuantumHygienePolicy, SecretKey, SpendingKind,
    SpvBlockHeader, UtxoInput, POOL_CHECKPOINT_PAYLOAD_LEN, POOL_CHECKPOINT_SCRIPT_LEN,
    RBF_SEQUENCE, SIGHASH_ALL,
};
use mastercoin_wire::dust::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
use mastercoin_wire::hash::{hash160, sha256d};
use mastercoin_wire::script::{OP_PUSHDATA1, OP_PUSHDATA2, OP_RETURN};
use mastercoin_wire::tx::{OutPoint, Transaction};
use mastercoin_wire::{Address, AddressKind, Network};

const REGTEST_BITS: u32 = 0x207f_ffff;

fn sample_outpoint(tag: u8, vout: u32) -> OutPoint {
    OutPoint {
        txid: [tag; 32],
        vout,
    }
}

fn p2wpkh_addr(sk: &SecretKey, network: Network) -> Address {
    Address {
        network,
        kind: AddressKind::P2wpkh(hash160(&sk.compressed_pubkey())),
    }
}

fn p2tr_addr(sk: &SecretKey, network: Network) -> Address {
    Address {
        network,
        kind: AddressKind::P2tr(sk.taproot_output_xonly()),
    }
}

/// Mine a valid regtest/low-difficulty 80-byte Bitcoin block header committing `merkle_root_le`
/// on top of `prev_block_le`.
fn mine_header(prev_block_le: [u8; 32], merkle_root_le: [u8; 32], bits: u32) -> SpvBlockHeader {
    for nonce in 0..1_000_000u32 {
        let hdr = SpvBlockHeader::from_fields(
            0x2000_0000,
            prev_block_le,
            merkle_root_le,
            1_766_200_000 + nonce,
            bits,
            nonce,
        );
        if hdr.verify_pow().is_ok() {
            return hdr;
        }
    }
    panic!("failed to mine header under bits=0x{:08x}", bits);
}

#[test]
fn p2wpkh_and_p2tr_pool_anchors_hit_exact_169_and_170_vb_with_valid_rbf_signatures() {
    let sponsor_sk = SecretKey::from_bytes([0x11; 32], Network::Testnet).unwrap();
    let ratcheted_change_sk = SecretKey::from_bytes([0x22; 32], Network::Testnet).unwrap();
    let pool_id = [0x42; 32];
    let state_root = [0x9a; 32];

    // 1. Production StrictAtRest P2WPKH 1-in-2-out 48B MSC1 anchor -> exact 169 vB
    let req_wpkh = BuildPoolAnchorRequest {
        expected_network: Network::Testnet,
        pool_id,
        epoch: 77,
        state_root,
        sponsor_inputs: vec![UtxoInput {
            outpoint: sample_outpoint(0xa1, 0),
            value_sats: 50_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sponsor_sk.clone()),
        }],
        change_address: p2wpkh_addr(&ratcheted_change_sk, Network::Testnet),
        fee_rate_sat_vb: 5,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        anti_fee_sniping_height: 210_500,
        hygiene_policy: QuantumHygienePolicy::StrictAtRest,
    };

    let built_wpkh = build_pool_checkpoint_tx_rbf(&req_wpkh).expect("P2WPKH pool anchor build");
    assert!(built_wpkh.signed);
    assert_eq!(built_wpkh.modeled_vsize, 169);
    assert_eq!(built_wpkh.actual_vsize, 169);
    assert_eq!(built_wpkh.fee_sats, 169 * 5);
    assert_eq!(built_wpkh.change_sats, 50_000 - 169 * 5);
    assert_eq!(built_wpkh.tx.lock_time, 210_500);
    assert_eq!(built_wpkh.tx.inputs[0].sequence, RBF_SEQUENCE);
    assert_eq!(built_wpkh.tx.outputs[0].value, 0);
    assert_eq!(
        built_wpkh.tx.outputs[0].script_pubkey.len(),
        POOL_CHECKPOINT_SCRIPT_LEN
    );

    // Wire round-trip + external BIP-143 ECDSA verification committing to RBF_SEQUENCE & lock_time
    let roundtrip = Transaction::deserialize(&built_wpkh.tx.serialize()).expect("BIP141 decode");
    assert_eq!(roundtrip.vsize(), 169);
    let wit_sig = &roundtrip.inputs[0].witness[0];
    assert_eq!(*wit_sig.last().unwrap(), SIGHASH_ALL as u8);
    let der = &wit_sig[..wit_sig.len() - 1];
    let pkh = hash160(&sponsor_sk.compressed_pubkey());
    let sighash = bip143_p2wpkh_sighash(&roundtrip, 0, &pkh, 50_000);
    assert!(verify_ecdsa_der(&sponsor_sk.compressed_pubkey(), &sighash, der).unwrap());

    // Quantum-hygiene audit confirms Tier-1 at-rest cleanliness (0 exposed keys, 0 reused change keys)
    let q_report = audit_tx_quantum_exposure(&roundtrip);
    assert!(q_report.tier1_at_rest_clean);

    // Payload round-trips to exact (pool_tag, epoch, state_root)
    let (decoded_tag, decoded_epoch, decoded_root) =
        decode_pool_checkpoint_opreturn_script(&roundtrip.outputs[0].script_pubkey).unwrap();
    assert_eq!(decoded_tag, checkpoint_pool_tag(&pool_id));
    assert_eq!(decoded_epoch, 77);
    assert_eq!(decoded_root, state_root);

    // 2. Permissive P2TR 1-in-2-out 48B MSC1 anchor -> exact 170 vB
    let req_tr = BuildPoolAnchorRequest {
        sponsor_inputs: vec![UtxoInput {
            outpoint: sample_outpoint(0xb2, 1),
            value_sats: 50_000,
            kind: SpendingKind::P2tr,
            secret_key: Some(sponsor_sk),
        }],
        change_address: p2tr_addr(&ratcheted_change_sk, Network::Testnet),
        hygiene_policy: QuantumHygienePolicy::Permissive,
        ..req_wpkh
    };
    let built_tr = build_pool_checkpoint_tx_rbf(&req_tr).expect("P2TR pool anchor build");
    assert!(built_tr.signed);
    assert_eq!(built_tr.modeled_vsize, 170);
    assert_eq!(built_tr.actual_vsize, 170);
    assert_eq!(built_tr.tx.inputs[0].sequence, RBF_SEQUENCE);
}

#[test]
fn spv_verifier_accepts_authentic_6_conf_merkle_branch_for_pool_anchor() {
    let sponsor_sk = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
    let change_sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
    let pool_id = [0x55; 32];
    let state_root = [0xcd; 32];

    let built = build_pool_checkpoint_tx_rbf(&BuildPoolAnchorRequest {
        expected_network: Network::Regtest,
        pool_id,
        epoch: 12,
        state_root,
        sponsor_inputs: vec![UtxoInput {
            outpoint: sample_outpoint(0xc3, 0),
            value_sats: 25_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sponsor_sk),
        }],
        change_address: p2wpkh_addr(&change_sk, Network::Regtest),
        fee_rate_sat_vb: 2,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        anti_fee_sniping_height: 500,
        hygiene_policy: QuantumHygienePolicy::StrictAtRest,
    })
    .unwrap();

    // Build a 4-tx block Merkle tree: [coinbase, anchor_tx, sibling2, sibling3]
    let tx0_le = [0x01; 32];
    let tx1_le = built.tx.txid_bytes();
    let tx2_le = [0x02; 32];
    let tx3_le = [0x03; 32];

    let mut p01 = [0u8; 64];
    p01[..32].copy_from_slice(&tx0_le);
    p01[32..].copy_from_slice(&tx1_le);
    let h01 = sha256d(&p01);

    let mut p23 = [0u8; 64];
    p23[..32].copy_from_slice(&tx2_le);
    p23[32..].copy_from_slice(&tx3_le);
    let h23 = sha256d(&p23);

    let mut root_in = [0u8; 64];
    root_in[..32].copy_from_slice(&h01);
    root_in[32..].copy_from_slice(&h23);
    let merkle_root_le = sha256d(&root_in);

    let branch = vec![
        MerkleProofStep {
            sibling_le: tx0_le,
            sibling_is_right: false,
        },
        MerkleProofStep {
            sibling_le: h23,
            sibling_is_right: true,
        },
    ];

    // Mine 6 contiguous headers (anchor block + 5 children)
    let mut headers = Vec::with_capacity(6);
    let h0 = mine_header([0xaa; 32], merkle_root_le, REGTEST_BITS);
    headers.push(h0);
    for i in 1..6u8 {
        let prev = headers.last().unwrap().block_hash_le();
        headers.push(mine_header(prev, [i; 32], REGTEST_BITS));
    }

    let verified =
        verify_spv_pool_anchor(&built.tx, &branch, &headers, &pool_id, 6).expect("6-conf SPV pass");
    assert_eq!(verified.pool_tag, checkpoint_pool_tag(&pool_id));
    assert_eq!(verified.epoch, 12);
    assert_eq!(verified.state_root, state_root);
    assert_eq!(verified.anchor_txid_le, tx1_le);
    assert_eq!(verified.anchor_block_hash_le, h0.block_hash_le());
    assert_eq!(verified.confirmations, 6);
}

#[test]
fn attack_non_canonical_op_return_pushes_and_legacy_40b_scripts_refused() {
    let pool_id = [0x77; 32];
    let state_root = [0x88; 32];
    let canonical = pool_checkpoint_opreturn_script(&pool_id, 9, &state_root);
    assert_eq!(canonical.len(), POOL_CHECKPOINT_SCRIPT_LEN);

    // Attack 1 (Rule B.11): Non-minimal OP_PUSHDATA1 (0x4c 0x30) wrapping the identical 48B payload
    let mut pushdata1 = vec![OP_RETURN, OP_PUSHDATA1, POOL_CHECKPOINT_PAYLOAD_LEN as u8];
    pushdata1.extend_from_slice(&canonical[2..]);
    assert!(
        decode_pool_checkpoint_opreturn_script(&pushdata1).is_err(),
        "OP_PUSHDATA1 non-minimal 48B MSC1 push must be rejected"
    );

    // Attack 2 (Rule B.11): Non-minimal OP_PUSHDATA2 (0x4d 0x30 0x00)
    let mut pushdata2 = vec![OP_RETURN, OP_PUSHDATA2, 0x30, 0x00];
    pushdata2.extend_from_slice(&canonical[2..]);
    assert!(decode_pool_checkpoint_opreturn_script(&pushdata2).is_err());

    // Attack 3 (Rule B.6): Un-pooled legacy 40-byte MSC1 script lacks pool_tag binding
    let legacy_40b = mastercoin_wire::script::msc1_checkpoint_script(9, &state_root).unwrap();
    assert!(
        decode_pool_checkpoint_opreturn_script(&legacy_40b).is_err(),
        "legacy 40-byte un-pooled MSC1 script must be refused by pool-bound verifier"
    );

    // Attack 4: Trailing garbage byte after canonical 50-byte script
    let mut trailing = canonical;
    trailing.push(0x00);
    assert!(decode_pool_checkpoint_opreturn_script(&trailing).is_err());
}

#[test]
fn attack_cross_network_zero_fee_quantum_reuse_and_bad_locktime_refused() {
    let testnet_sk = SecretKey::from_bytes([0x41; 32], Network::Testnet).unwrap();
    let mainnet_sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
    let fresh_testnet_sk = SecretKey::from_bytes([0x43; 32], Network::Testnet).unwrap();

    let base_req = BuildPoolAnchorRequest {
        expected_network: Network::Testnet,
        pool_id: [0x12; 32],
        epoch: 3,
        state_root: [0x34; 32],
        sponsor_inputs: vec![UtxoInput {
            outpoint: sample_outpoint(0xd4, 0),
            value_sats: 30_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(testnet_sk.clone()),
        }],
        change_address: p2wpkh_addr(&fresh_testnet_sk, Network::Testnet),
        fee_rate_sat_vb: 4,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        anti_fee_sniping_height: 100,
        hygiene_policy: QuantumHygienePolicy::StrictAtRest,
    };

    // Attack 1 (Rule B.7): Mainnet change address on Testnet request
    let mut wrong_net_change = base_req.clone();
    wrong_net_change.change_address = p2wpkh_addr(&mainnet_sk, Network::Mainnet);
    assert!(build_pool_checkpoint_tx_rbf(&wrong_net_change).is_err());

    // Attack 2 (Rule B.7): Mainnet signing key on Testnet request
    let mut wrong_net_key = base_req.clone();
    wrong_net_key.sponsor_inputs[0].secret_key = Some(mainnet_sk);
    assert!(build_pool_checkpoint_tx_rbf(&wrong_net_key).is_err());

    // Attack 3 (Rule B.10): Zero fee_rate_sat_vb or zero pool_id / zero state_root
    let mut zero_fee = base_req.clone();
    zero_fee.fee_rate_sat_vb = 0;
    assert!(build_pool_checkpoint_tx_rbf(&zero_fee).is_err());

    let mut zero_pool = base_req.clone();
    zero_pool.pool_id = [0u8; 32];
    assert!(build_pool_checkpoint_tx_rbf(&zero_pool).is_err());

    let mut zero_root = base_req.clone();
    zero_root.state_root = [0u8; 32];
    assert!(build_pool_checkpoint_tx_rbf(&zero_root).is_err());

    // Attack 4 (Rule B.10): Unix-timestamp locktime (>= 500_000_000) passed as block height
    let mut timestamp_locktime = base_req.clone();
    timestamp_locktime.anti_fee_sniping_height = 500_000_000;
    assert!(build_pool_checkpoint_tx_rbf(&timestamp_locktime).is_err());

    // Attack 5 (StrictAtRest quantum hygiene): Reusing spent sponsor input key as change output
    let mut reused_change = base_req.clone();
    reused_change.change_address = p2wpkh_addr(&testnet_sk, Network::Testnet);
    assert!(
        build_pool_checkpoint_tx_rbf(&reused_change).is_err(),
        "StrictAtRest must reject un-ratcheted sponsor change key reuse"
    );

    // Attack 6 (StrictAtRest quantum hygiene): P2TR change address exposes raw key at rest
    let mut p2tr_change = base_req;
    p2tr_change.change_address = p2tr_addr(&fresh_testnet_sk, Network::Testnet);
    assert!(build_pool_checkpoint_tx_rbf(&p2tr_change).is_err());
}

#[test]
fn attack_spv_tampered_merkle_low_pow_broken_chain_wrong_pool_and_cve_2012_2459_refused() {
    let sponsor_sk = SecretKey::from_bytes([0x51; 32], Network::Regtest).unwrap();
    let change_sk = SecretKey::from_bytes([0x52; 32], Network::Regtest).unwrap();
    let pool_a = [0xa1; 32];
    let pool_b = [0xb2; 32];

    let built = build_pool_checkpoint_tx_rbf(&BuildPoolAnchorRequest {
        expected_network: Network::Regtest,
        pool_id: pool_a,
        epoch: 19,
        state_root: [0xef; 32],
        sponsor_inputs: vec![UtxoInput {
            outpoint: sample_outpoint(0xe5, 0),
            value_sats: 20_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(sponsor_sk),
        }],
        change_address: p2wpkh_addr(&change_sk, Network::Regtest),
        fee_rate_sat_vb: 2,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        anti_fee_sniping_height: 0,
        hygiene_policy: QuantumHygienePolicy::StrictAtRest,
    })
    .unwrap();

    let txid = built.tx.txid_bytes();
    let h0 = mine_header([0x10; 32], txid, REGTEST_BITS);
    let h1 = mine_header(h0.block_hash_le(), [0x20; 32], REGTEST_BITS);

    // Baseline 2-conf single-tx block passes
    assert!(verify_spv_pool_anchor(&built.tx, &[], &[h0, h1], &pool_a, 2).is_ok());

    // Attack 1: Insufficient confirmations (2 < required 6)
    assert!(verify_spv_pool_anchor(&built.tx, &[], &[h0, h1], &pool_a, 6).is_err());

    // Attack 2: Cross-pool replay (anchor from pool_a presented as pool_b)
    assert!(verify_spv_pool_anchor(&built.tx, &[], &[h0, h1], &pool_b, 2).is_err());

    // Attack 3: Tampered Merkle sibling hash
    let bad_step = MerkleProofStep {
        sibling_le: [0x99; 32],
        sibling_is_right: true,
    };
    assert!(verify_spv_pool_anchor(&built.tx, &[bad_step], &[h0, h1], &pool_a, 2).is_err());

    // Attack 4: CVE-2012-2459 duplicate-txid Merkle sibling malleability (sibling == txid)
    let mut dup_pair = [0u8; 64];
    dup_pair[..32].copy_from_slice(&txid);
    dup_pair[32..].copy_from_slice(&txid);
    let malleated_root = sha256d(&dup_pair);
    let h_dup = mine_header([0x10; 32], malleated_root, REGTEST_BITS);
    let dup_step = MerkleProofStep {
        sibling_le: txid,
        sibling_is_right: true,
    };
    assert!(
        verify_spv_pool_anchor(&built.tx, &[dup_step], &[h_dup], &pool_a, 1).is_err(),
        "CVE-2012-2459 self-sibling Merkle step must be refused"
    );

    // Attack 5: Broken prev_block linkage in child header
    let h1_unlinked = mine_header([0xff; 32], [0x20; 32], REGTEST_BITS);
    assert!(verify_spv_pool_anchor(&built.tx, &[], &[h0, h1_unlinked], &pool_a, 2).is_err());

    // Attack 6: Header failing PoW target (tight mainnet Genesis bits 0x1d00ffff with unmined nonce)
    let low_pow_hdr =
        SpvBlockHeader::from_fields(0x2000_0000, [0x10; 32], txid, 1_766_200_000, 0x1d00_ffff, 0);
    assert!(verify_spv_pool_anchor(&built.tx, &[], &[low_pow_hdr], &pool_a, 1).is_err());

    // Attack 7: Malformed compact nBits (negative bit, zero mantissa, 256-bit overflow)
    assert!(compact_bits_to_target_be(0x1d80_ffff).is_err());
    assert!(compact_bits_to_target_be(0x1d00_0000).is_err());
    assert!(compact_bits_to_target_be(0x2301_0000).is_err());

    // Attack 8: Equivocating transaction carrying two distinct MSC1 outputs in one tx
    let mut equivocating_tx = built.tx.clone();
    let second_msc1 = pool_checkpoint_opreturn_script(&pool_a, 20, &[0xab; 32]);
    equivocating_tx.outputs.push(mastercoin_wire::tx::TxOut {
        value: 0,
        script_pubkey: second_msc1,
    });
    let eq_hdr = mine_header([0x10; 32], equivocating_tx.txid_bytes(), REGTEST_BITS);
    assert!(verify_spv_pool_anchor(&equivocating_tx, &[], &[eq_hdr], &pool_a, 1).is_err());
}
