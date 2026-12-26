//! Adversarial security regression tests for `mastercoin-escrow::multisig`
//! (ESCROW-SEC-1 duplicate-pubkey quorum forgery + 520B P2SH limit, ESCROW-SEC-2 BIP-62 MINIMALDATA).

use mastercoin_escrow::multisig::{
    assemble_p2sh_multisig_script_sig, legacy_p2sh_sighash, push_script_data,
    sign_p2sh_multisig_input, verify_p2sh_multisig_script_sig, EscrowTopology,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::SIGHASH_ALL;
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

fn sample_tx() -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0x11; 32],
                vout: 0,
            },
            script_sig: vec![],
            sequence: 0xffff_fffe,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value: 50_000,
            script_pubkey: vec![0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
        }],
        lock_time: 0,
    }
}

#[test]
fn escrow_sec1_rejects_duplicate_pubkey_redeem_script_single_signer_quorum_forgery() {
    let sk_a = SecretKey::from_bytes([0x11; 32], Network::Regtest).unwrap();
    let sk_b = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
    let pk_a = sk_a.compressed_pubkey();
    let pk_b = sk_b.compressed_pubkey();

    // Hand-craft a hostile 2-of-3 redeemScript with duplicate pubkey [pk_a, pk_a, pk_b]:
    // OP_2 <pk_a> <pk_a> <pk_b> OP_3 OP_CHECKMULTISIG
    let mut evil_redeem = vec![0x52];
    evil_redeem.push(33);
    evil_redeem.extend_from_slice(&pk_a);
    evil_redeem.push(33);
    evil_redeem.extend_from_slice(&pk_a);
    evil_redeem.push(33);
    evil_redeem.extend_from_slice(&pk_b);
    evil_redeem.push(0x53);
    evil_redeem.push(0xae);

    let p2sh_spk = Address {
        network: Network::Regtest,
        kind: AddressKind::P2sh(hash160(&evil_redeem)),
    }
    .script_pubkey();

    let mut tx = sample_tx();
    let sighash = legacy_p2sh_sighash(&tx, 0, &evil_redeem).unwrap();
    let mut sig_a = sk_a.sign_ecdsa_der(&sighash);
    sig_a.push(SIGHASH_ALL as u8);

    // Signer A supplies TWO copies of their own signature to forge a 2-of-3 quorum!
    let mut script_sig = vec![0x00];
    push_script_data(&mut script_sig, &sig_a).unwrap();
    push_script_data(&mut script_sig, &sig_a).unwrap();
    push_script_data(&mut script_sig, &evil_redeem).unwrap();
    tx.inputs[0].script_sig = script_sig;

    let err = verify_p2sh_multisig_script_sig(&tx, 0, &p2sh_spk)
        .expect_err("duplicate-pubkey redeemScript must be rejected");
    assert!(
        err.contains("duplicate public keys"),
        "expected duplicate pubkey rejection, got: {err}"
    );
}

#[test]
fn escrow_sec2_rejects_non_minimal_pushdata_malleability_in_script_sig() {
    let sk_b = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
    let sk_s = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
    let sk_a = SecretKey::from_bytes([0x33; 32], Network::Regtest).unwrap();

    let topo = EscrowTopology::Standard2Of3 {
        buyer: sk_b.compressed_pubkey(),
        seller: sk_s.compressed_pubkey(),
        agent: sk_a.compressed_pubkey(),
    };
    let escrow = topo.to_escrow_script(Network::Regtest).unwrap();
    let mut tx = sample_tx();

    let p1 = sign_p2sh_multisig_input(&tx, 0, &escrow, &sk_b).unwrap();
    let p2 = sign_p2sh_multisig_input(&tx, 0, &escrow, &sk_s).unwrap();

    // Canonical assembly verifies cleanly.
    let canonical = assemble_p2sh_multisig_script_sig(&tx, 0, &escrow, &[p1.clone(), p2.clone()]).unwrap();
    tx.inputs[0].script_sig = canonical;
    assert_eq!(
        verify_p2sh_multisig_script_sig(&tx, 0, &escrow.script_pubkey)
            .unwrap()
            .len(),
        2
    );

    // Non-minimal OP_PUSHDATA1 for a <=75-byte signature violates BIP-62 MINIMALDATA and must fail!
    let mut ordered = vec![p1, p2];
    ordered.sort_by_key(|p| {
        escrow
            .sorted_pubkeys
            .iter()
            .position(|pk| pk == &p.pubkey)
            .unwrap()
    });
    let mut non_minimal = vec![0x00];
    non_minimal.push(0x4c); // OP_PUSHDATA1 for <=75B sig (non-minimal!)
    non_minimal.push(ordered[0].sig_with_hashtype.len() as u8);
    non_minimal.extend_from_slice(&ordered[0].sig_with_hashtype);
    push_script_data(&mut non_minimal, &ordered[1].sig_with_hashtype).unwrap();
    push_script_data(&mut non_minimal, &escrow.redeem_script).unwrap();
    tx.inputs[0].script_sig = non_minimal;

    let err = verify_p2sh_multisig_script_sig(&tx, 0, &escrow.script_pubkey)
        .expect_err("non-minimal OP_PUSHDATA1 must be rejected");
    assert!(
        err.contains("MINIMALDATA"),
        "expected MINIMALDATA error, got: {err}"
    );
}
