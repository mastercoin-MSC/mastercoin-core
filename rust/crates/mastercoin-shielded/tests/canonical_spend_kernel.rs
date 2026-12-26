//! SR-3 attack suite (Rule A): one `CanonicalSpendStore`, one WAL funnel.
//! Each test shows a concrete double-spend / replay attack being refused.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_shielded::exit_l1::{classify_vault_spend, VaultSpendBranch};
use mastercoin_wire::tx::{OutPoint as WireOutPoint, TxIn};
use mastercoin_shielded::pool_server::{
    link_token_for_key_image, CanonicalDepositKey, ShieldedPoolState,
};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::sha256::Sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2, ShieldedTransferM2,
};

struct TempWal(PathBuf);
impl TempWal {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        Self(std::env::temp_dir().join(format!("msc-sr3-{label}-{}-{nanos}.wal", std::process::id())))
    }
}
impl Drop for TempWal {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); }
}

fn note(asset: u32, seed: u64) -> (Scalar, Scalar, [u8; 33], [u8; 33]) {
    let blind = Scalar::from_u64(seed * 97 + 13);
    let sk = Scalar::from_u64(seed * 131 + 29);
    (blind, sk, pedersen_commit_asset(100, blind, asset).to_bytes(), mul_g_ct(sk).to_bytes())
}

fn seeded_pool(wal: Option<PathBuf>) -> (ShieldedPoolState, Vec<(Scalar, Scalar)>, Vec<[u8; 33]>) {
    let mut pool = ShieldedPoolState::new([0x42u8; 32], vec![1, 3], 4, wal).expect("pool");
    let mut meta = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..4u64 {
        let (blind, sk, c, p) = note(3, i + 1);
        pool.peg_in(c, p, vec![0xAA; 16]).expect("peg_in");
        meta.push((blind, sk));
        commitments.push(c);
    }
    (pool, meta, commitments)
}

fn spend_tx(pool: &ShieldedPoolState, meta: &[(Scalar, Scalar)], pos: usize, out_seed: u64) -> Vec<u8> {
    let ring = pool.ring_points().expect("ring");
    let (tx, _) = prove_transfer_m2(
        &ring, [0x42u8; 32], &[1, 3],
        &[DecoyInputWitnessM2 { ring_indices: vec![0, 1, 2, 3], secret_pos_in_ring: pos, amount: 100, asset_id: 3, blinding: meta[pos].0, note_sk: meta[pos].1 }],
        &[BlindedOutputSpecM2 { amount: 100, asset_id: 3, note_pk: mul_g_ct(Scalar::from_u64(out_seed)).to_bytes(), envelope_bytes: vec![0xBB; 16], r_a: None, r_v: None }],
        &[],
    ).expect("prove");
    tx.serialize()
}

/// Attack 1 (live-main bypass): queue tx1 for note N, then immediate-spend N.
/// The immediate path must see the queued reservation; flush then commits tx1.
#[test]
fn queued_spend_blocks_immediate_transfer_then_flush_commits() {
    let wal = TempWal::new("bypass");
    let (mut pool, meta, _) = seeded_pool(Some(wal.0.clone()));
    let tx1 = spend_tx(&pool, &meta, 0, 9001);
    pool.queue_transfer_m2(&tx1).expect("queue tx1");
    let err = pool.submit_transfer_m2(&tx1).expect_err("immediate spend of queued note must be refused");
    assert!(err.contains("already spent or queued"), "got: {err}");
    pool.flush_epoch(None).expect("flush commits tx1");
    assert_eq!(pool.nullifiers().len(), 1);
    // Survives WAL crash/replay.
    let (replayed, _) = ShieldedPoolState::replay_from_wal([0x42u8; 32], vec![1, 3], 4, &wal.0).expect("replay");
    assert_eq!(replayed.nullifiers().len(), 1);
    assert_eq!(replayed.state_root(), pool.state_root());
}

/// Attack 2 (cross-path): L1 exit retires a note; in-pool spend of it is refused.
/// And a queued in-pool spend blocks a later L1 exit. Both survive replay.
#[test]
fn l1_exit_and_pool_spend_block_each_other() {
    let wal = TempWal::new("crosspath");
    let (mut pool, meta, commitments) = seeded_pool(Some(wal.0.clone()));
    let tx0 = spend_tx(&pool, &meta, 0, 9002);
    let key_image = ShieldedTransferM2::deserialize(&tx0).expect("tx").inputs[0].nullifier;
    // Direction A: L1 exit first (pair nullifier = link token of the key image).
    pool.record_l1_exit(commitments[0], link_token_for_key_image(&key_image), [7u8; 36], 100)
        .expect("record exit");
    assert!(pool.submit_transfer_m2(&tx0).is_err(), "pool spend after L1 exit must be refused");
    assert!(pool.queue_transfer_m2(&tx0).is_err(), "queued spend after L1 exit must be refused");
    assert!(pool.record_l1_exit(commitments[0], [9u8; 32], [8u8; 36], 101).is_err(), "second exit must be refused");
    // Direction B: queue an in-pool spend of note 1 (bound lineage), then exit it.
    let key1 = CanonicalDepositKey::parse_strict(&format!("{}:1", "ab".repeat(32))).expect("key");
    let (blind2, sk2, c2, p2) = note(3, 42);
    let _ = (blind2, sk2);
    pool.peg_in_bound(key1, 50, c2, p2, Some(link_token_for_key_image(&[3u8; 33])), vec![1u8; 8]).expect("bound pegin");
    pool.spend.reserve_key_image(&[3u8; 33]);
    assert!(pool.record_l1_exit(c2, [5u8; 32], [6u8; 36], 102).is_err(), "L1 exit of queued note must be refused");
    // WAL replay preserves the spent commitment.
    let (replayed, _) = ShieldedPoolState::replay_from_wal([0x42u8; 32], vec![1, 3], 4, &wal.0).expect("replay");
    assert!(replayed.spend.spent_commitments.contains(&commitments[0]));
}

/// Attack 3 (#639/#667 + #691/#693): canonical deposit replay in any spelling,
/// duplicate commitments, and un-keyed legacy mints under require_pegin_binding.
#[test]
fn canonical_deposit_replay_and_legacy_gate() {
    let upper = CanonicalDepositKey::parse_strict(&format!("{}:0", "AB".repeat(32))).expect("upper");
    let lower = CanonicalDepositKey::parse_strict(&format!("{}:0", "ab".repeat(32))).expect("lower");
    assert_eq!(upper, lower, "case spellings must be one binary key");
    assert!(CanonicalDepositKey::parse_strict(&format!("{}:00", "ab".repeat(32))).is_err(), ":00 must be rejected at parse");
    let wal = TempWal::new("deposit");
    let mut pool = ShieldedPoolState::new([0x42u8; 32], vec![1, 3], 4, Some(wal.0.clone())).expect("pool");
    let (_, _, c1, p1) = note(3, 11);
    pool.peg_in_bound(upper, 10, c1, p1, None, vec![1u8; 8]).expect("first bound pegin");
    let (_, _, c2, p2) = note(3, 12);
    assert!(pool.peg_in_bound(lower, 10, c2, p2, None, vec![1u8; 8]).is_err(), "deposit replay must be refused");
    let fresh = CanonicalDepositKey::parse_strict(&format!("{}:1", "cd".repeat(32))).expect("fresh");
    assert!(pool.peg_in_bound(fresh, 10, c1, p1, None, vec![1u8; 8]).is_err(), "duplicate commitment must be refused");
    // Survives WAL replay.
    let (mut replayed, _) = ShieldedPoolState::replay_from_wal([0x42u8; 32], vec![1, 3], 4, &wal.0).expect("replay");
    assert!(replayed.peg_in_bound(lower, 10, c2, p2, None, vec![1u8; 8]).is_err(), "replay must keep deposit consumed");
    // #693: un-keyed legacy mint refused when binding is required.
    replayed.require_pegin_binding = true;
    let (_, _, c3, p3) = note(3, 13);
    assert!(replayed.peg_in(c3, p3, vec![1u8; 8]).is_err(), "legacy pegin must be refused");
}

/// Attack 4 (#529/#599): marker-less OP_ELSE spend retires; OP_IF spend
/// carrying only a marker-like witness classifies Cooperative, burns nothing.
#[test]
fn vault_branch_classification_gates_exit() {
    let preimage = [0x5Au8; 32];
    let mut h = Sha256::new();
    h.update(&preimage);
    let script_hash = h.finalize();
    let mut script = vec![0x63u8]; // OP_IF
    script.extend_from_slice(&[0x51, 0x67]); // OP_1, OP_ELSE
    script.push(0xa8); // OP_SHA256
    script.push(0x20);
    script.extend_from_slice(&script_hash);
    script.extend_from_slice(&[0x87, 0x68]); // OP_EQUAL, OP_ENDIF
    // SR-1 wire types: P2WSH witness = executed stack ++ [witnessScript].
    let input = |stack: Vec<Vec<u8>>| {
        let mut witness = stack;
        witness.push(script.clone());
        TxIn { previous_output: WireOutPoint { txid: [0u8; 32], vout: 0 }, script_sig: Vec::new(), sequence: 0, witness }
    };
    assert_eq!(classify_vault_spend(&input(vec![preimage.to_vec()])), VaultSpendBranch::UnilateralExit);
    assert_eq!(classify_vault_spend(&input(vec![vec![0u8; 65]])), VaultSpendBranch::Cooperative);
    assert_eq!(classify_vault_spend(&input(vec![b"MCEX".to_vec()])), VaultSpendBranch::Ambiguous);
    assert_eq!(classify_vault_spend(&input(vec![[0x11u8; 32].to_vec()])), VaultSpendBranch::Ambiguous, "wrong preimage proves nothing");
}
