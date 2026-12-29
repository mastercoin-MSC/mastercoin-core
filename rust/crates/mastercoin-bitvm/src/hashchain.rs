//! The slice's disputed computation: a length-`N` SHA-256 hash chain.
//!
//! This is deliberately **not** a SNARK/STARK verifier. Script can execute
//! `OP_SHA256`, so a single false step is checkable on-chain. Binding the
//! chain input to an MSC claim is a hash of the claim fields; whether that
//! claim matches Mastercoin L1 burns is a watcher duty, not a Script fact.

use mastercoin_wire::hash::{sha256, Sha256};

use crate::error::BitvmError;

/// Intermediate states committed by the operator (`s0 ..= sN`).
pub const CHAIN_LEN: usize = 4;
pub const STATE_COUNT: usize = CHAIN_LEN + 1;

pub const MSC_ASSET_TICKER: &[u8; 3] = b"MSC";
pub const MSC_PROPERTY_ID: u32 = 1;

/// MSC claim the operator asserts. Script binds `chain_input(claim)` as `s0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MscClaim {
    pub property_id: u32,
    pub amount: u64,
    pub pegout_txid: [u8; 32],
    pub destination_spk_hash: [u8; 32],
}

impl MscClaim {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + 4 + 8 + 32 + 32);
        out.extend_from_slice(MSC_ASSET_TICKER);
        out.extend_from_slice(&self.property_id.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.pegout_txid);
        out.extend_from_slice(&self.destination_spk_hash);
        out
    }
}

/// `s0` for a claim: domain-separated SHA-256 of the MSC claim encoding.
pub fn chain_input(claim: &MscClaim) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Mastercoin:BitVM:HashChain:s0:v1");
    h.update(&claim.encode());
    h.finalize()
}

/// Honest step: `s_{i+1} = SHA256(s_i)`.
pub fn step(state: &[u8; 32]) -> [u8; 32] {
    sha256(state)
}

/// Honest evaluation of the full chain.
pub fn evaluate_chain(s0: [u8; 32]) -> [[u8; 32]; STATE_COUNT] {
    let mut states = [[0u8; 32]; STATE_COUNT];
    states[0] = s0;
    for i in 0..CHAIN_LEN {
        states[i + 1] = step(&states[i]);
    }
    states
}

pub fn commitments(states: &[[u8; 32]; STATE_COUNT]) -> [[u8; 32]; STATE_COUNT] {
    let mut out = [[0u8; 32]; STATE_COUNT];
    for i in 0..STATE_COUNT {
        out[i] = sha256(&states[i]);
    }
    out
}

/// First index `i` where `SHA256(s_i) != s_{i+1}`, if any.
pub fn first_false_step(states: &[[u8; 32]; STATE_COUNT]) -> Option<usize> {
    (0..CHAIN_LEN).find(|&i| step(&states[i]) != states[i + 1])
}

pub fn parse_states(flat: &[u8]) -> Result<[[u8; 32]; STATE_COUNT], BitvmError> {
    if flat.len() != STATE_COUNT * 32 {
        return Err(BitvmError::InvalidInput(format!(
            "expected {} state bytes, got {}",
            STATE_COUNT * 32,
            flat.len()
        )));
    }
    let mut states = [[0u8; 32]; STATE_COUNT];
    for i in 0..STATE_COUNT {
        states[i].copy_from_slice(&flat[i * 32..(i + 1) * 32]);
    }
    Ok(states)
}
