//! Regression tests for the shielded fuzz-harness OOM finding (PR #467):
//! deserializers must validate an attacker-controlled count/length against
//! the format maximum and the remaining input BEFORE `Vec::with_capacity`,
//! so a tiny hostile buffer cannot force a huge allocation.
//!
//! Each hostile test asserts the patched "exceeds" rejection. On unpatched
//! code the u32 ring/notes sites attempt a hundreds-of-GB allocation
//! (abort / OOM, e.g. under `ulimit -v`), and the u16 sites fall through to
//! a plain "unexpected EOF" error with no "exceeds" validation message —
//! either way these tests fail before the fix and pass after it.

use mastercoin_shielded::shielded::ShieldedTransfer;
use mastercoin_shielded::shielded_m2::ProveM2Request;
use mastercoin_shielded::shielded_v2::ProveV2Request;

/// Ring-length value from the minimized PR #467 seed
/// (`oom-prove-v2-request-ring-len`): 1,537,227,142 entries x 144 B.
const HOSTILE_RING_LEN: u32 = 0x5B86_D586;

fn assert_capped<T>(res: Result<T, String>, site: &str) {
    let err = match res {
        Ok(_) => panic!("{site}: hostile length must be refused"),
        Err(e) => e,
    };
    assert!(
        err.contains("exceeds"),
        "{site}: expected pre-allocation cap rejection, got: {err}"
    );
}

// ---------------------------------------------------------------------------
// ProveV2Request (shielded_v2.rs) — the site the fuzzer named, plus siblings
// ---------------------------------------------------------------------------

#[test]
fn prove_v2_hostile_ring_len_refused_before_allocation() {
    let mut buf = vec![0u8; 32]; // pool_id
    buf.extend_from_slice(&HOSTILE_RING_LEN.to_be_bytes());
    assert_capped(ProveV2Request::deserialize(&buf), "prove-v2 ring_len");
}

#[test]
fn prove_v2_hostile_num_inputs_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_len = 0
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_inputs
    assert_capped(ProveV2Request::deserialize(&buf), "prove-v2 num_inputs");
}

#[test]
fn prove_v2_hostile_num_outputs_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_len
    buf.extend_from_slice(&0u16.to_be_bytes()); // num_inputs
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_outputs
    assert_capped(ProveV2Request::deserialize(&buf), "prove-v2 num_outputs");
}

#[test]
fn prove_v2_hostile_envelope_len_refused() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_len
    buf.extend_from_slice(&0u16.to_be_bytes()); // num_inputs
    buf.extend_from_slice(&1u16.to_be_bytes()); // num_outputs = 1
    buf.extend_from_slice(&0u64.to_be_bytes()); // amount
    buf.extend_from_slice(&1u32.to_be_bytes()); // asset_id
    buf.extend_from_slice(&[1u8; 32]); // blinding scalar (< N)
    buf.extend_from_slice(&[2u8; 33]); // note_pk
    buf.extend_from_slice(&u32::MAX.to_be_bytes()); // ev_len
    assert_capped(ProveV2Request::deserialize(&buf), "prove-v2 ev_len");
}

#[test]
fn prove_v2_hostile_num_exits_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_len
    buf.extend_from_slice(&0u16.to_be_bytes()); // num_inputs
    buf.extend_from_slice(&0u16.to_be_bytes()); // num_outputs
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_exits
    assert_capped(ProveV2Request::deserialize(&buf), "prove-v2 num_exits");
}

#[test]
fn prove_v2_empty_request_still_parses() {
    let mut buf = vec![7u8; 32];
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    let req = ProveV2Request::deserialize(&buf).expect("empty prove-v2 request must parse");
    assert!(req.ring.is_empty() && req.inputs.is_empty());
    assert!(req.outputs.is_empty() && req.exits.is_empty());
}

// ---------------------------------------------------------------------------
// ProveM2Request (shielded_m2.rs) — sibling named in PR #467
// ---------------------------------------------------------------------------

#[test]
fn prove_m2_hostile_allowed_assets_refused_before_allocation() {
    let mut buf = vec![0u8; 32]; // pool_id
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // acnt, no asset ids follow
    assert_capped(
        ProveM2Request::deserialize(&buf),
        "prove-m2 allowed_asset_ids",
    );
}

#[test]
fn prove_m2_hostile_pool_notes_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // acnt = 0
    buf.extend_from_slice(&HOSTILE_RING_LEN.to_be_bytes()); // n_notes
    assert_capped(ProveM2Request::deserialize(&buf), "prove-m2 pool_notes");
}

#[test]
fn prove_m2_hostile_num_inputs_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // acnt
    buf.extend_from_slice(&0u32.to_be_bytes()); // n_notes
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // n_in
    assert_capped(ProveM2Request::deserialize(&buf), "prove-m2 num_inputs");
}

#[test]
fn prove_m2_hostile_ring_indices_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // acnt
    buf.extend_from_slice(&0u32.to_be_bytes()); // n_notes
    buf.extend_from_slice(&1u16.to_be_bytes()); // n_in = 1
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // k ring_indices, none follow
    assert_capped(ProveM2Request::deserialize(&buf), "prove-m2 ring_indices");
}

#[test]
fn prove_m2_hostile_num_outputs_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // acnt
    buf.extend_from_slice(&0u32.to_be_bytes()); // n_notes
    buf.extend_from_slice(&0u16.to_be_bytes()); // n_in
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // n_out
    assert_capped(ProveM2Request::deserialize(&buf), "prove-m2 num_outputs");
}

#[test]
fn prove_m2_hostile_envelope_len_refused() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // acnt
    buf.extend_from_slice(&0u32.to_be_bytes()); // n_notes
    buf.extend_from_slice(&0u16.to_be_bytes()); // n_in
    buf.extend_from_slice(&1u16.to_be_bytes()); // n_out = 1
    buf.extend_from_slice(&0u64.to_be_bytes()); // amount
    buf.extend_from_slice(&1u32.to_be_bytes()); // asset_id
    buf.extend_from_slice(&[1u8; 32]); // r_a scalar
    buf.extend_from_slice(&[1u8; 32]); // r_v scalar
    buf.extend_from_slice(&[2u8; 33]); // note_pk
    buf.extend_from_slice(&u32::MAX.to_be_bytes()); // ev_len
    assert_capped(ProveM2Request::deserialize(&buf), "prove-m2 ev_len");
}

#[test]
fn prove_m2_hostile_num_exits_refused_before_allocation() {
    let mut buf = vec![0u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes()); // acnt
    buf.extend_from_slice(&0u32.to_be_bytes()); // n_notes
    buf.extend_from_slice(&0u16.to_be_bytes()); // n_in
    buf.extend_from_slice(&0u16.to_be_bytes()); // n_out
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // n_ex
    assert_capped(ProveM2Request::deserialize(&buf), "prove-m2 num_exits");
}

#[test]
fn prove_m2_empty_request_still_parses() {
    let mut buf = vec![9u8; 32];
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    let req = ProveM2Request::deserialize(&buf).expect("empty prove-m2 request must parse");
    assert!(req.pool_notes.is_empty() && req.inputs.is_empty());
    assert!(req.outputs.is_empty() && req.exits.is_empty());
}

// ---------------------------------------------------------------------------
// ShieldedTransfer v1 (shielded.rs) — same unchecked-count pattern
// ---------------------------------------------------------------------------

#[test]
fn shielded_v1_hostile_num_outputs_refused_before_allocation() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u32.to_be_bytes()); // ring_size
    buf.extend_from_slice(&0u64.to_be_bytes()); // exit_amount
    buf.extend_from_slice(&0u16.to_be_bytes()); // addr_len = 0
    buf.extend_from_slice(&[0u8; 33]); // c_in_blinded
    buf.extend_from_slice(&[0u8; 33]); // nullifier
    buf.extend_from_slice(&u16::MAX.to_be_bytes()); // num_outputs, none follow
    assert_capped(ShieldedTransfer::deserialize(&buf), "v1 num_outputs");
}
