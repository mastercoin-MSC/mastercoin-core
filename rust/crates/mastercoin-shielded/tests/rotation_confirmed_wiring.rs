//! DB-1 (#306, PR #621 follow-on): a transfer accepted by the pool
//! starts PROVISIONAL and reaches ROTATION-CONFIRMED only through
//! the production caller `ShieldedPoolState::confirm_rotation` (the
//! entry point the operator's L1 watcher drives, also exposed as
//! admin `POST /v2/transfer/confirm-rotation`), after which the read
//! surface (`transfer_state`, `GET /v2/transfer/<digest>`) returns
//! the confirming rotation tx and block.
//!
//! Mutation check: removing the `confirm_rotation` store in
//! `apply_rotation_observed_inner` (pool_server.rs) makes
//! `provisional_transfer_confirms_through_production_path` fail,
//! because the read surface then stays PROVISIONAL forever.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_shielded::force_exit::{Exposure, TransferState, ROTATION_CONFIRMATIONS};
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_wire::hex;

struct TempWalGuard(PathBuf);

impl TempWalGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "msc-rotation-{label}-{}-{nanos}.wal",
            std::process::id()
        )))
    }
}

impl Drop for TempWalGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn make_pegin_note(asset_id: u32, amount: u64, seed: u64) -> (Scalar, Scalar, [u8; 33], [u8; 33]) {
    let blind = Scalar::from_u64(seed * 97 + 13);
    let note_sk = Scalar::from_u64(seed * 131 + 29);
    let commitment = pedersen_commit_asset(amount, blind, asset_id).to_bytes();
    let note_pk = mul_g_ct(note_sk).to_bytes();
    (blind, note_sk, commitment, note_pk)
}

fn build_transfer(
    pool: &ShieldedPoolState,
    pool_id: [u8; 32],
    asset_id: u32,
    notes_meta: &[(Scalar, Scalar)],
    spend: usize,
    out_seed: u64,
) -> Vec<u8> {
    let ring_pts = pool.ring_points().expect("ring points");
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &[1, asset_id],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: spend,
            amount: 100,
            asset_id,
            blinding: notes_meta[spend].0,
            note_sk: notes_meta[spend].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id,
            note_pk: mul_g_ct(Scalar::from_u64(out_seed)).to_bytes(),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build transfer");
    tx.serialize()
}

#[test]
fn provisional_transfer_confirms_through_production_path() {
    let wal = TempWalGuard::new("confirm");
    let pool_id = [0x42u8; 32];
    let asset_id = 3u32;
    let mut pool = ShieldedPoolState::new(pool_id, vec![1, asset_id], 4, Some(wal.0.clone()))
        .expect("pool init");
    let mut notes_meta = Vec::new();
    for i in 0..4u64 {
        let (blind, sk, c, p) = make_pegin_note(asset_id, 100, i + 1);
        pool.peg_in(c, p, vec![0xAA; 16]).expect("peg_in");
        notes_meta.push((blind, sk));
    }
    // Build both transfers against the initial ring before either lands.
    let tx1_bytes = build_transfer(&pool, pool_id, asset_id, &notes_meta, 0, 9001);
    let tx2_bytes = build_transfer(&pool, pool_id, asset_id, &notes_meta, 1, 9002);

    // Production acceptance (immediate + epoch-queue paths): both
    // transfers surface PROVISIONAL, never final, with no rotation
    // evidence in the JSON fields.
    let digest1 = pool.submit_transfer_m2(&tx1_bytes).expect("submit tx1");
    let digest2 = pool.queue_transfer_m2(&tx2_bytes).expect("queue tx2");
    for digest in [&digest1, &digest2] {
        let st = pool.transfer_state(digest).expect("accepted transfer tracked");
        assert_eq!(st.status_label(), "PROVISIONAL");
        assert!(!st.is_final());
        assert_eq!(st.exposure(), Exposure::IntraEpochMaliceUncovered);
        assert!(!st.json_fields().contains("rotation_tx"));
    }

    let rotation_tx = [0x24u8; 32];
    let rotation_block = 800_000u32;

    // Attack: confirmation for a transfer the pool never accepted is
    // refused, so ROTATION-CONFIRMED cannot be attached to a forged
    // digest.
    assert!(pool
        .confirm_rotation(
            &[0xFFu8; 32],
            rotation_tx,
            rotation_block,
            rotation_block + ROTATION_CONFIRMATIONS,
        )
        .is_err());
    assert!(pool.transfer_state(&[0xFFu8; 32]).is_none());

    // Shallow observation (1 confirmation) does not confirm: depth is
    // derived from tip/block inside the caller, never asserted.
    let shallow = pool
        .confirm_rotation(&digest1, rotation_tx, rotation_block, rotation_block)
        .expect("shallow observation accepted");
    assert_eq!(shallow.status_label(), "PROVISIONAL");
    assert_eq!(
        pool.transfer_state(&digest1).unwrap().status_label(),
        "PROVISIONAL"
    );

    // At ROTATION_CONFIRMATIONS depth the production caller advances
    // the state and the read surface shows tx + block.
    let tip_confirmed = rotation_block + ROTATION_CONFIRMATIONS - 1;
    let done = pool
        .confirm_rotation(&digest1, rotation_tx, rotation_block, tip_confirmed)
        .expect("confirm rotation");
    assert!(matches!(
        done,
        TransferState::RotationConfirmed { rotation_tx: t, rotation_block: b, .. }
            if t == rotation_tx && b == rotation_block
    ));
    let read = pool.transfer_state(&digest1).expect("tracked");
    assert!(read.is_final());
    assert_eq!(read.status_label(), "ROTATION-CONFIRMED");
    assert_eq!(read.exposure(), Exposure::RotatedFinal);
    let fields = read.json_fields();
    assert!(fields.contains(r#""transfer_state":"ROTATION-CONFIRMED""#), "{fields}");
    assert!(
        fields.contains(&format!(r#""rotation_tx":"{}""#, hex::encode(&rotation_tx))),
        "{fields}"
    );
    assert!(fields.contains(r#""rotation_block":800000"#), "{fields}");

    // The queued transfer's rotation may be observed confirmed while
    // it is still queued; flushing the epoch afterwards must not
    // reset it to PROVISIONAL, and WAL replay (whose rotation record
    // precedes the epoch record for digest2) must restore it.
    let rotation_tx2 = [0x77u8; 32];
    pool.confirm_rotation(&digest2, rotation_tx2, rotation_block + 10, tip_confirmed + 10)
        .expect("confirm tx2 rotation");
    assert!(pool.transfer_state(&digest2).unwrap().is_final());
    pool.flush_epoch(None).expect("flush epoch");
    assert!(pool.transfer_state(&digest2).unwrap().is_final());

    // Reorg: re-observing with a tip below the rotation block rolls
    // the confirmed reading back to PROVISIONAL.
    let rolled = pool
        .confirm_rotation(&digest1, rotation_tx, rotation_block, rotation_block - 1)
        .expect("reorg observation");
    assert_eq!(rolled.status_label(), "PROVISIONAL");
    assert!(!pool.transfer_state(&digest1).unwrap().is_final());

    // Re-confirm, then WAL replay restores the confirmed surface.
    pool.confirm_rotation(&digest1, rotation_tx, rotation_block, tip_confirmed)
        .expect("re-confirm after reorg");
    let (replayed, _torn) =
        ShieldedPoolState::replay_from_wal(pool_id, vec![1, asset_id], 4, &wal.0)
            .expect("replay wal");
    let restored = replayed.transfer_state(&digest1).expect("restored");
    assert!(restored.is_final(), "replayed state: {restored}");
    assert!(restored
        .json_fields()
        .contains(&hex::encode(&rotation_tx)));
    assert!(replayed.transfer_state(&digest2).unwrap().is_final());
}
