//! P2WSH script builders for the dispute graph.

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

/// Vault: operator Assert, or recovery after `t_recover` blocks.
pub fn vault_script(
    operator_pk: &[u8; 33],
    recovery_pk: &[u8; 33],
    t_recover: u32,
) -> Result<Vec<u8>, BitvmError> {
    let mut s = Vec::new();
    s.push(OP_IF);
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

fn append_setup_multisig(script: &mut Vec<u8>, setup_pks: &[[u8; 33]], verify: bool) -> Result<(), BitvmError> {
    if setup_pks.len() < 2 || setup_pks.len() > 16 {
        return Err(BitvmError::InvalidInput(
            "setup committee size must be 2..=16".into(),
        ));
    }
    push_script_num(script, setup_pks.len() as i64)?;
    for pk in setup_pks {
        push(script, pk)?;
    }
    push_script_num(script, setup_pks.len() as i64)?;
    script.push(if verify {
        OP_CHECKMULTISIGVERIFY
    } else {
        OP_CHECKMULTISIG
    });
    Ok(())
}

/// Assert output.
///
/// Stack selectors on top: first `OP_IF` is payout. Else second `OP_IF` is
/// disprove. Else challenge.
pub fn assert_script(
    operator_pk: &[u8; 33],
    setup_pks: &[[u8; 33]],
    t_challenge: u32,
    expected_s0: &[u8; 32],
    claimed_sn: &[u8; 32],
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    let frag = hashchain_disprove_fragment(expected_s0, claimed_sn, commits)?;
    let mut s = Vec::new();
    s.push(OP_IF);
    push_script_num(&mut s, t_challenge as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    push(&mut s, operator_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    s.push(OP_IF);
    append_setup_multisig(&mut s, setup_pks, true)?;
    s.extend_from_slice(&frag);
    s.push(OP_ELSE);
    append_setup_multisig(&mut s, setup_pks, false)?;
    s.push(OP_ENDIF);
    s.push(OP_ENDIF);
    cap_script(s, "assert")
}

/// Challenge output: operator response timeout, disprove, or unanswered slash.
pub fn challenge_script(
    operator_pk: &[u8; 33],
    setup_pks: &[[u8; 33]],
    recovery_pk: &[u8; 33],
    t_response: u32,
    expected_s0: &[u8; 32],
    claimed_sn: &[u8; 32],
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    let frag = hashchain_disprove_fragment(expected_s0, claimed_sn, commits)?;
    let mut s = Vec::new();
    s.push(OP_IF);
    push_script_num(&mut s, t_response as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    push(&mut s, operator_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    s.push(OP_IF);
    append_setup_multisig(&mut s, setup_pks, true)?;
    s.extend_from_slice(&frag);
    s.push(OP_ELSE);
    push_script_num(&mut s, t_response as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    push(&mut s, recovery_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    s.push(OP_ENDIF);
    cap_script(s, "challenge")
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

/// Consume `s_i`, `s_j`, `index` (index on top). Leaves a single true/false.
pub fn hashchain_disprove_fragment(
    expected_s0: &[u8; 32],
    claimed_sn: &[u8; 32],
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    let mut s = Vec::new();
    s.push(OP_DUP);
    push_script_num(&mut s, CHAIN_LEN as i64)?;
    s.push(OP_LESSTHAN);
    s.push(OP_IF);
    append_indexed_step_check(&mut s, commits)?;
    s.push(OP_ELSE);
    s.push(OP_DUP);
    push_script_num(&mut s, CHAIN_LEN as i64)?;
    s.push(OP_NUMEQUALVERIFY);
    s.push(OP_DROP);
    // stack: s0, sn. Endpoint fault if s0 != expected or sn != claimed.
    s.push(OP_DUP);
    push(&mut s, claimed_sn)?;
    s.push(OP_EQUAL);
    s.push(OP_NOT);
    s.push(OP_SWAP);
    s.push(OP_DROP);
    s.push(OP_SWAP);
    push(&mut s, expected_s0)?;
    s.push(OP_EQUAL);
    s.push(OP_NOT);
    s.push(OP_BOOLOR);
    s.push(OP_ENDIF);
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

/// Same hash-chain disprove leaf, encoded as a Taproot tapscript.
/// The vault itself stays P2WSH. This leaf exists so the slice can build a
/// BIP-341 tree over the identical predicate.
pub fn taproot_disprove_leaf(
    setup_xonly: &[[u8; 32]],
    expected_s0: &[u8; 32],
    claimed_sn: &[u8; 32],
    commits: &[[u8; 32]; STATE_COUNT],
) -> Result<Vec<u8>, BitvmError> {
    if setup_xonly.len() < 2 {
        return Err(BitvmError::InvalidInput(
            "taproot setup leaf needs at least 2 keys".into(),
        ));
    }
    let frag = hashchain_disprove_fragment(expected_s0, claimed_sn, commits)?;
    let mut s = Vec::new();
    // Tapscript disables CHECKMULTISIG. CHECKSIGADD is the N-of-N form.
    push(&mut s, &setup_xonly[0])?;
    s.push(OP_CHECKSIG);
    for pk in &setup_xonly[1..] {
        push(&mut s, pk)?;
        s.push(0xba); // OP_CHECKSIGADD
    }
    push_script_num(&mut s, setup_xonly.len() as i64)?;
    s.push(OP_NUMEQUALVERIFY);
    s.extend_from_slice(&frag);
    Ok(s)
}
