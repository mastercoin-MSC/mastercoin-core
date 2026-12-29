//! P2WSH script builders for the dispute graph.
//!
//! CSV is a lower bound. A branch that becomes valid after a delay stays
//! valid. Payout and disprove are mutually exclusive by the chain predicate,
//! not by a closing window.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::script::{p2wsh_script_pubkey, push_data};

use crate::error::BitvmError;
use crate::hashchain::{CHAIN_LEN, STATE_COUNT};
use crate::opcodes::*;

fn push(script: &mut Vec<u8>, data: &[u8]) -> Result<(), BitvmError> {
    push_data(script, data).map_err(BitvmError::from)
}

pub fn push_script_num(script: &mut Vec<u8>, n: i64) -> Result<(), BitvmError> {
    if n == 0 {
        script.push(OP_0);
        return Ok(());
    }
    if (1..=16).contains(&n) {
        script.push(OP_1 + (n as u8) - 1);
        return Ok(());
    }
    let neg = n < 0;
    let mut v = if neg { -n } else { n } as u64;
    let mut bytes = Vec::new();
    while v > 0 {
        bytes.push((v & 0xff) as u8);
        v >>= 8;
    }
    if bytes.last().copied().unwrap_or(0) & 0x80 != 0 {
        bytes.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        *bytes.last_mut().unwrap() |= 0x80;
    }
    push(script, &bytes)
}

pub fn encode_script_num(n: i64) -> Vec<u8> {
    let mut s = Vec::new();
    if n == 0 {
        return s;
    }
    let _ = push_script_num(&mut s, n);
    if s.len() == 1 && (OP_1..=OP_16).contains(&s[0]) {
        return vec![(s[0] - OP_1 + 1) as u8];
    }
    if s.is_empty() {
        return s;
    }
    s[1..].to_vec()
}

/// Vault: operator and setup must both sign the Assert spend.
/// Recovery is the documented timeout.
pub fn vault_script(
    operator_pk: &[u8; 33],
    setup_pk: &[u8; 33],
    recovery_pk: &[u8; 33],
    t_recover: u32,
) -> Result<Vec<u8>, BitvmError> {
    let mut s = Vec::new();
    s.push(OP_IF);
    push(&mut s, setup_pk)?;
    s.push(OP_CHECKSIGVERIFY);
    push(&mut s, operator_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    push_script_num(&mut s, t_recover as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    push(&mut s, recovery_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    Ok(s)
}

/// Assert output: delayed payout that opens the committed chain, or
/// delay-free disprove. No challenge round.
pub fn assert_script(
    operator_pk: &[u8; 33],
    setup_pk: &[u8; 33],
    t_challenge: u32,
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    let payout = payout_chain_fragment(commits)?;
    let disprove = hashchain_disprove_fragment(commits)?;
    let mut s = Vec::new();
    s.push(OP_IF);
    push_script_num(&mut s, t_challenge as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    push(&mut s, setup_pk)?;
    s.push(OP_CHECKSIGVERIFY);
    push(&mut s, operator_pk)?;
    s.push(OP_CHECKSIGVERIFY);
    s.extend_from_slice(&payout);
    s.push(OP_ELSE);
    push(&mut s, setup_pk)?;
    s.push(OP_CHECKSIGVERIFY);
    s.extend_from_slice(&disprove);
    s.push(OP_ENDIF);
    cap_script(s, "assert")
}

fn cap_script(s: Vec<u8>, name: &str) -> Result<Vec<u8>, BitvmError> {
    if s.len() > MAX_SCRIPT_SIZE {
        return Err(BitvmError::Script(format!(
            "{name} script {} exceeds MAX_SCRIPT_SIZE {MAX_SCRIPT_SIZE}",
            s.len()
        )));
    }
    Ok(s)
}

/// Witness pushes `s0..sN` with `sN` on top. Every state is checked against
/// its commitment, and every step must hash forward.
pub fn payout_chain_fragment(commits: &[[u8; 32]; STATE_COUNT]) -> Result<Vec<u8>, BitvmError> {
    let mut s = Vec::new();
    for i in (1..STATE_COUNT).rev() {
        s.push(OP_DUP);
        s.push(OP_SHA256);
        push(&mut s, &commits[i])?;
        s.push(OP_EQUALVERIFY);
        s.push(OP_OVER);
        s.push(OP_SHA256);
        s.push(OP_SWAP);
        s.push(OP_EQUALVERIFY);
    }
    s.push(OP_DUP);
    s.push(OP_SHA256);
    push(&mut s, &commits[0])?;
    s.push(OP_EQUALVERIFY);
    s.push(OP_DROP);
    s.push(OP_1);
    Ok(s)
}

/// Consume `s_i`, `s_j`, `index` with `index` on top.
/// Both opened states must match the operator commitments.
pub fn hashchain_disprove_fragment(
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    let mut s = Vec::new();
    append_indexed_step_check(&mut s, commits)?;
    Ok(s)
}

fn append_indexed_step_check(
    s: &mut Vec<u8>,
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<(), BitvmError> {
    for i in 0..CHAIN_LEN {
        s.push(OP_DUP);
        push_script_num(s, i as i64)?;
        s.push(OP_NUMEQUAL);
        s.push(OP_IF);
        s.push(OP_DROP);
        s.push(OP_OVER);
        s.push(OP_SHA256);
        push(s, &commits[i])?;
        s.push(OP_EQUALVERIFY);
        s.push(OP_DUP);
        s.push(OP_SHA256);
        push(s, &commits[i + 1])?;
        s.push(OP_EQUALVERIFY);
        s.push(OP_SWAP);
        s.push(OP_SHA256);
        s.push(OP_EQUAL);
        s.push(OP_NOT);
        s.push(OP_ELSE);
    }
    s.push(OP_0);
    for _ in 0..CHAIN_LEN {
        s.push(OP_ENDIF);
    }
    Ok(())
}

pub fn p2wsh_spk(witness_script: &[u8]) -> Vec<u8> {
    p2wsh_script_pubkey(&sha256(witness_script))
}

pub fn taproot_disprove_leaf(
    setup_xonly: &[u8; 32],
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    let frag = hashchain_disprove_fragment(commits)?;
    let mut s = Vec::new();
    push(&mut s, setup_xonly)?;
    s.push(OP_CHECKSIGVERIFY);
    s.extend_from_slice(&frag);
    Ok(s)
}
