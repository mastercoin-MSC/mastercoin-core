//! Regression tests for the issue #306 / PR #467 finding: the shielded
//! proof-request parsers (`ProveV2Request::deserialize`,
//! `ProveM2Request::deserialize`) allocated `Vec::with_capacity(count)`
//! directly from an untrusted `u32` count, so a tiny hostile buffer could
//! force a huge allocation (OOM / abort). Oversized, over-remaining, and
//! truncated inputs must return a normal parse error instead.

use mastercoin_shielded::secp256k1::AffinePoint;
use mastercoin_shielded::shielded::ShieldedTransfer;
use mastercoin_shielded::shielded_m2::ProveM2Request;
use mastercoin_shielded::shielded_v2::{ProveV2Request, MAX_WIRE_EXITS};

fn g33() -> [u8; 33] {
    AffinePoint::G.to_bytes()
}

// --- ProveV2Request -------------------------------------------------------

#[test]
fn prove_v2_oversized_ring_len_errors_cleanly() {
    let mut buf = vec![0u8; 32]; // pool_id
    buf.extend_from_slice(&u32::MAX.to_be_bytes()); // ring_len
    assert!(ProveV2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_v2_ring_len_larger_than_remaining_errors_cleanly() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&2u32.to_be_bytes()); // claims two notes
    buf.extend_from_slice(&g33()); // ... but carries only one note (66 B)
    buf.extend_from_slice(&g33());
    assert!(ProveV2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_v2_truncated_and_empty_buffers_error_cleanly() {
    assert!(ProveV2Request::deserialize(&[]).is_err());
    assert!(ProveV2Request::deserialize(&[0u8; 10]).is_err());
    // Header claims one input, then the buffer just ends.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&u16::MAX.to_be_bytes());
    assert!(ProveV2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_v2_oversized_output_and_exit_counts_error_cleanly() {
    // Valid empty prefix, then a hostile u16 output count with no payload.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_len
    buf.extend_from_slice(&0u16.to_be_bytes()); // num_inputs
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_outputs
    assert!(ProveV2Request::deserialize(&buf).is_err());
    // Same for the exit count.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // num_outputs
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_exits
    assert!(ProveV2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_v2_valid_minimal_request_still_parses() {
    let mut buf = vec![7u8; 32];
    buf.extend_from_slice(&1u32.to_be_bytes()); // one ring note
    buf.extend_from_slice(&g33());
    buf.extend_from_slice(&g33());
    buf.extend_from_slice(&0u16.to_be_bytes()); // inputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // outputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // exits
    let req = ProveV2Request::deserialize(&buf).expect("valid request must parse");
    assert_eq!(req.pool_id, [7u8; 32]);
    assert_eq!(req.ring.len(), 1);
    assert!(req.inputs.is_empty() && req.outputs.is_empty() && req.exits.is_empty());
}

// --- ProveM2Request -------------------------------------------------------

#[test]
fn prove_m2_oversized_pool_notes_len_errors_cleanly() {
    let mut buf = vec![0u8; 32]; // pool_id
    buf.extend_from_slice(&0u16.to_be_bytes()); // allowed_asset_ids count
    buf.extend_from_slice(&u32::MAX.to_be_bytes()); // pool_notes count
    assert!(ProveM2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_m2_pool_notes_len_larger_than_remaining_errors_cleanly() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&2u32.to_be_bytes()); // claims two notes
    buf.extend_from_slice(&g33()); // ... but carries only one note (66 B)
    buf.extend_from_slice(&g33());
    assert!(ProveM2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_m2_truncated_and_oversized_inner_counts_error_cleanly() {
    assert!(ProveM2Request::deserialize(&[]).is_err());
    assert!(ProveM2Request::deserialize(&[0u8; 5]).is_err());
    // One input whose ring_indices count is huge relative to the input.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // allowed assets
    buf.extend_from_slice(&0u32.to_be_bytes()); // pool notes
    buf.extend_from_slice(&1u16.to_be_bytes()); // one input
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // its ring size
    assert!(ProveM2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_m2_oversized_u16_counts_error_cleanly() {
    // Hostile allowed_asset_ids count with no payload behind it.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // allowed_asset_ids count
    assert!(ProveM2Request::deserialize(&buf).is_err());
    // Valid empty prefix, then a hostile u16 output count.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // allowed assets
    buf.extend_from_slice(&0u32.to_be_bytes()); // pool notes
    buf.extend_from_slice(&0u16.to_be_bytes()); // inputs
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // outputs
    assert!(ProveM2Request::deserialize(&buf).is_err());
    // Same for the exit count.
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // outputs
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // exits
    assert!(ProveM2Request::deserialize(&buf).is_err());
}

#[test]
fn prove_m2_valid_minimal_request_still_parses() {
    let mut buf = vec![9u8; 32];
    buf.extend_from_slice(&1u16.to_be_bytes()); // one allowed asset
    buf.extend_from_slice(&31u32.to_be_bytes());
    buf.extend_from_slice(&1u32.to_be_bytes()); // one pool note
    buf.extend_from_slice(&g33());
    buf.extend_from_slice(&g33());
    buf.extend_from_slice(&0u16.to_be_bytes()); // inputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // outputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // exits
    let req = ProveM2Request::deserialize(&buf).expect("valid request must parse");
    assert_eq!(req.pool_id, [9u8; 32]);
    assert_eq!(req.allowed_asset_ids, vec![31]);
    assert_eq!(req.pool_notes.len(), 1);
    assert!(req.inputs.is_empty() && req.outputs.is_empty() && req.exits.is_empty());
}

// --- Neighbouring v1 transfer path ----------------------------------------

#[test]
fn shielded_transfer_huge_output_count_errors_cleanly() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&1u32.to_be_bytes()); // ring_size
    buf.extend_from_slice(&0u64.to_be_bytes()); // exit_amount
    buf.extend_from_slice(&0u16.to_be_bytes()); // exit address len
    buf.extend_from_slice(&[0u8; 33]); // c_in_blinded
    buf.extend_from_slice(&[0u8; 33]); // nullifier
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_outputs, no payload
    assert!(ShieldedTransfer::deserialize(&buf).is_err());
}

// --- Boundaries: 0, exact max, max + 1 ------------------------------------
// Added on the #504 rebase-onto-main branch. The oversized-count tests above
// would also fail on the remaining-bytes check alone; the max + 1 cases below
// carry a full payload, so only the MAX_WIRE_* cap can refuse them (deleting
// that cap makes these tests fail).

fn exit_entry() -> [u8; 14] {
    // asset_id (u32) + amount (u64) + address length (u16, empty address)
    let mut e = [0u8; 14];
    e[0..4].copy_from_slice(&1u32.to_be_bytes());
    e
}

#[test]
fn prove_v2_all_zero_counts_parse() {
    let mut buf = vec![3u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_len
    buf.extend_from_slice(&0u16.to_be_bytes()); // inputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // outputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // exits
    let req = ProveV2Request::deserialize(&buf).expect("all-zero request must parse");
    assert!(req.ring.is_empty() && req.inputs.is_empty());
    assert!(req.outputs.is_empty() && req.exits.is_empty());
}

#[test]
fn prove_m2_all_zero_counts_parse() {
    let mut buf = vec![4u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // allowed assets
    buf.extend_from_slice(&0u32.to_be_bytes()); // pool notes
    buf.extend_from_slice(&0u16.to_be_bytes()); // inputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // outputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // exits
    let req = ProveM2Request::deserialize(&buf).expect("all-zero request must parse");
    assert!(req.allowed_asset_ids.is_empty() && req.pool_notes.is_empty());
    assert!(req.inputs.is_empty() && req.outputs.is_empty() && req.exits.is_empty());
}

#[test]
fn prove_v2_max_exits_boundary() {
    let build = |n: u16| {
        let mut buf = vec![0u8; 32];
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&n.to_be_bytes());
        for _ in 0..n {
            buf.extend_from_slice(&exit_entry());
        }
        buf
    };
    let max = MAX_WIRE_EXITS as u16;
    let req = ProveV2Request::deserialize(&build(max)).expect("max exits must parse");
    assert_eq!(req.exits.len(), MAX_WIRE_EXITS);
    assert!(ProveV2Request::deserialize(&build(max + 1)).is_err());
}

#[test]
fn prove_m2_max_exits_boundary() {
    let build = |n: u16| {
        let mut buf = vec![0u8; 32];
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&n.to_be_bytes());
        for _ in 0..n {
            buf.extend_from_slice(&exit_entry());
        }
        buf
    };
    let max = MAX_WIRE_EXITS as u16;
    let req = ProveM2Request::deserialize(&build(max)).expect("max exits must parse");
    assert_eq!(req.exits.len(), MAX_WIRE_EXITS);
    assert!(ProveM2Request::deserialize(&build(max + 1)).is_err());
}

#[test]
fn prove_v2_ring_len_exact_fit_parses() {
    let mut buf = vec![5u8; 32];
    buf.extend_from_slice(&2u32.to_be_bytes()); // ring_len, exactly 2 * 66 B follow
    for _ in 0..4 {
        buf.extend_from_slice(&g33());
    }
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    let req = ProveV2Request::deserialize(&buf).expect("exact-fit ring must parse");
    assert_eq!(req.ring.len(), 2);
}
