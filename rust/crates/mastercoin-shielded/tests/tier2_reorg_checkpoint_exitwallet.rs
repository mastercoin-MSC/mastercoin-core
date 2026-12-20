//! SR-4 Tier-2 attack suite (Rule A): one concrete refusal each for
//! reorg unwind / shortfall halt, unsigned + off-curve bindings,
//! and oversized / bad-signature / under-fee / wrong-network exits.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_shielded::exit_l1::build_and_serialize_exit;
use mastercoin_shielded::exit_wallet::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::pool_server::{link_token_for_key_image, CanonicalDepositKey, ShieldedPoolState};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::SecretKey;
use mastercoin_wire::address::Address;
use mastercoin_wire::tx::Transaction;
use mastercoin_wire::Network;

fn wal(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    std::env::temp_dir().join(format!("msc-sr4-{label}-{}-{nanos}.wal", std::process::id()))
}
fn key(vout: u32) -> CanonicalDepositKey {
    CanonicalDepositKey::parse_strict(&format!("{}:{vout}", "ab".repeat(32))).unwrap()
}
fn bound_note(pool: &mut ShieldedPoolState, vout: u32, height: u32, seed: u64, token: Option<[u8; 32]>) -> [u8; 33] {
    let c = pedersen_commit_asset(100, Scalar::from_u64(seed * 97 + 13), 3).to_bytes();
    let p = mul_g_ct(Scalar::from_u64(seed * 131 + 29)).to_bytes();
    pool.peg_in_bound(key(vout), height, c, p, token, vec![1u8; 8]).expect("bound pegin");
    c
}

#[test]
fn unwind_restores_exit_never_resurrects_pool_spend() {
    let path = wal("unwind");
    let mut pool = ShieldedPoolState::new([0x42u8; 32], vec![1, 3], 4, Some(path.clone())).unwrap();
    let token = link_token_for_key_image(&[3u8; 33]);
    let c = bound_note(&mut pool, 0, 10, 1, Some(token));
    pool.record_l1_exit(c, [9u8; 32], [7u8; 36], 20).unwrap();
    assert!(pool.spend.spent_commitments.contains(&c));
    pool.spend.mark_key_image_spent([4u8; 33]); // unrelated in-pool PoolSpend
    pool.unwind_l1_above(15).unwrap();
    assert!(!pool.spend.spent_commitments.contains(&c), "exit above fork unwinds");
    let lineage = pool.spend.lineages.get(&c).expect("lineage restored");
    assert_eq!(lineage.state, 0);
    assert_eq!(lineage.live_link_token, Some(token));
    assert!(pool.spend.spent_key_images.contains(&[4u8; 33]), "PoolSpend never resurrects");
    // Restored note exits exactly once more; replay preserves it.
    pool.record_l1_exit(c, [9u8; 32], [7u8; 36], 21).unwrap();
    assert!(pool.record_l1_exit(c, [8u8; 32], [6u8; 36], 22).is_err());
    let (replayed, _) = ShieldedPoolState::replay_from_wal([0x42u8; 32], vec![1, 3], 4, &path).unwrap();
    assert!(replayed.spend.spent_commitments.contains(&c));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn unwind_unspent_deposit_tombstones_and_shortfall_halts() {
    let mut pool = ShieldedPoolState::new([0x42u8; 32], vec![1, 3], 4, None).unwrap();
    let gone = bound_note(&mut pool, 1, 40, 2, None);
    pool.unwind_l1_above(35).unwrap();
    assert!(!pool.notes.iter().any(|n| n.commitment == gone));
    let c2 = pedersen_commit_asset(100, Scalar::from_u64(7), 3).to_bytes();
    let p2 = mul_g_ct(Scalar::from_u64(9)).to_bytes();
    assert!(pool.peg_in_bound(key(1), 41, c2, p2, None, vec![1u8; 8]).is_err(), "tombstoned deposit cannot re-mint");

    let mut pool2 = ShieldedPoolState::new([0x42u8; 32], vec![1, 3], 4, None).unwrap();
    let token = link_token_for_key_image(&[5u8; 33]);
    let spent = bound_note(&mut pool2, 2, 30, 3, Some(token));
    pool2.spend.reserve_key_image(&[5u8; 33]); // note is spent/queued in-pool
    pool2.unwind_l1_above(25).unwrap();
    assert!(pool2.pool_reorg_shortfall_halted, "shortfall latches halted");
    assert!(pool2.notes.iter().any(|n| n.commitment == spent), "spent note is not unbound");
    let err = pool2.queue_transfer_m2(&[]).expect_err("halted pool refuses spends");
    assert!(err.contains("halted"), "got: {err}");
    assert!(pool2.record_l1_exit(spent, [1u8; 32], [2u8; 36], 31).is_err());
}

fn ops() -> [[u8; 33]; 3] { [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")] }
fn note33(seed: u8) -> [u8; 33] { let mut n = [0u8; 33]; n[0] = 2; n[1..].copy_from_slice(&sha256(&[seed; 32])); n }

#[test]
fn unsigned_or_bad_schnorr_binding_and_offcurve_keys_refused() {
    let mut reg = BindingRegistry::new(0);
    let vault = Outpoint { tx_hash: [9u8; 32], vout: 0 };
    let idx = reg.bind(&note33(5), &vault, 100_000).unwrap();
    let pool = [42u8; 32];
    let proof = BindingProof { note_commitment: note33(5), vault_outpoint: vault, denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    let unsigned = quorum_checkpoint(&pool, 1, &reg, vec![ops()[0], ops()[1]]);
    assert_eq!(wallet_verify_binding(&proof, &unsigned, &pool, &ops(), 1), Err(ForceExitError::CheckpointNotAuthenticated));
    let signed = quorum_checkpoint_signed(&pool, 1, &reg, &[synthetic_secret(b"op1"), synthetic_secret(b"op2")]);
    assert!(wallet_verify_binding(&proof, &signed, &pool, &ops(), 1).is_ok());
    let mut bad = signed.clone(); bad.signatures[0][40] ^= 1;
    assert_eq!(wallet_verify_binding(&proof, &bad, &pool, &ops(), 1), Err(ForceExitError::CheckpointNotAuthenticated));
    assert!(detect_equivocation(&unsigned, &signed, &ops()).is_none(), "unsigned payload manufactures no equivocation");
    let other = quorum_checkpoint_signed(&pool, 1, &BindingRegistry::new(0), &[synthetic_secret(b"op1"), synthetic_secret(b"op2")]);
    assert!(detect_equivocation(&signed, &other, &ops()).is_some());

    let off_holder = [0xffu8; 33];
    assert_eq!(VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, off_holder, ops(), 800_000, sha256(&[9u8; 32])), Err(ForceExitError::OffCurvePubkey));
    let mut off_op = ops(); off_op[1] = [0xffu8; 33];
    assert_eq!(VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, synthetic_pubkey(b"holder-A"), off_op, 800_000, sha256(&[9u8; 32])), Err(ForceExitError::OffCurvePubkey));
}

fn holder_secret() -> [u8; 32] { sha256(b"sr4 holder secret") }
fn pkg() -> ExitPackage {
    let holder = SecretKey::from_bytes(holder_secret(), Network::Regtest).unwrap().compressed_pubkey();
    let preimage = sha256(b"sr4 preimage");
    let vault = VaultDescriptor::new(VaultOuterForm::default_form(), 100_000, holder, ops(), 800_000, sha256(&preimage)).unwrap();
    let op = Outpoint { tx_hash: sha256(b"sr4 outpoint"), vout: 1 };
    let note = note33(9);
    ExitPackage::new(op, vault, preimage, derive_nullifier(&note, &op), note).unwrap()
}
fn addr(label: &[u8]) -> Address {
    Address::p2wpkh_from_pubkey(&SecretKey::from_bytes(sha256(label), Network::Regtest).unwrap().compressed_pubkey(), Network::Regtest)
}

#[test]
fn audit_refuses_bad_sig_oversized_underfee_and_wrong_network() {
    let pos = ExitPosition::new(pkg(), addr(b"payout"), addr(b"anchor")).unwrap();
    assert_eq!(EXIT_TX_MAX_VSIZE_VB, 267);
    let at = pos.package.vault.cltv_height();
    let pay = pos.payout_script_pubkey(); let anch = pos.anchor_script_pubkey();
    let good = build_and_serialize_exit(&pos.package, &holder_secret(), 3, at, &pay, &anch).unwrap();
    assert!(good.vsize <= EXIT_TX_MAX_VSIZE_VB, "valid exit vsize {} over cap", good.vsize);
    assert!(audit_signed_exit(&pos, &good.raw).is_ok());
    // Non-DER / high-S class: garbage witness signature, SIGHASH byte kept.
    let mut tx = Transaction::deserialize(&good.raw).unwrap();
    let mut sig = vec![0xffu8; 71]; sig.push(0x01); tx.inputs[0].witness[0] = sig;
    assert!(matches!(audit_signed_exit(&pos, &tx.serialize()), Err(ExitWalletError::BadSignature(_))));
    // Oversized: padding the witness pushes measured vsize past the cap.
    let mut tx2 = Transaction::deserialize(&good.raw).unwrap();
    let mut big = vec![0xABu8; 400]; big.push(0x01); tx2.inputs[0].witness[0] = big;
    assert!(matches!(audit_signed_exit(&pos, &tx2.serialize()), Err(ExitWalletError::ExitTooLarge { .. })));
    // Under-fee: rate 1 pays 180 sats, below the measured vsize in sats.
    let cheap = build_and_serialize_exit(&pos.package, &holder_secret(), 1, at, &pay, &anch).unwrap();
    assert!(matches!(audit_signed_exit(&pos, &cheap.raw), Err(ExitWalletError::FeeBelowMeasuredVsize { .. })), "fee {} vsize {}", cheap.fee_sats, cheap.vsize);
    // Wrong network position.
    assert!(matches!(ExitPosition::new_with_network(pkg(), addr(b"payout"), addr(b"anchor"), Network::Mainnet), Err(ExitWalletError::WrongNetwork { .. })));
}
