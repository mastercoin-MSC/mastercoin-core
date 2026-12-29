//! P2WSH scripts for a pre-signed optimistic dispute graph.
//!
//! Lamport public hashes and the ADD operands are fixed at setup, before any
//! claim exists. Payout is CSV plus signatures. Disprove opens the claimed sum
//! and checks ADD against the committed operands.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::script::{p2wsh_script_pubkey, push_data};

use crate::addclaim::{BoundOperands, CLAIM_BITS, C_BITS};
use crate::error::BitvmError;
use crate::lamport::LamportPublic;
use crate::opcodes::*;
use crate::setup::validate_committee;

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
    let mut v = n.unsigned_abs();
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

fn append_committee(s: &mut Vec<u8>, setup_pks: &[[u8; 33]]) -> Result<(), BitvmError> {
    validate_committee(setup_pks)?;
    for pk in setup_pks {
        push(s, pk)?;
        s.push(OP_CHECKSIGVERIFY);
    }
    Ok(())
}

pub fn vault_script(
    operator_pk: &[u8; 33],
    setup_pks: &[[u8; 33]],
    recovery_pk: &[u8; 33],
    t_recover: u32,
    claim_pk: &LamportPublic,
    operands: BoundOperands,
) -> Result<Vec<u8>, BitvmError> {
    claim_pk.validate()?;
    BoundOperands::new(operands.a, operands.b)?;
    let mut s = Vec::new();
    s.push(OP_IF);
    append_committee(&mut s, setup_pks)?;
    push(&mut s, operator_pk)?;
    s.push(OP_CHECKSIGVERIFY);
    append_verify_and_drop_bits(&mut s, claim_pk)?;
    // The funded P2WSH address commits to these constants. The drops keep
    // CLEANSTACK; the operator never supplies `a` or `b` in the witness.
    push_script_num(&mut s, operands.a as i64)?;
    s.push(OP_DROP);
    push_script_num(&mut s, operands.b as i64)?;
    s.push(OP_DROP);
    s.push(OP_1);
    s.push(OP_ELSE);
    push_script_num(&mut s, t_recover as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    push(&mut s, recovery_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    cap_script(s, "vault")
}

pub fn assert_script(
    operator_pk: &[u8; 33],
    setup_pks: &[[u8; 33]],
    t_challenge: u32,
    claim_pk: &LamportPublic,
    operands: BoundOperands,
) -> Result<Vec<u8>, BitvmError> {
    claim_pk.validate()?;
    BoundOperands::new(operands.a, operands.b)?;
    let mut s = Vec::new();
    s.push(OP_IF);
    push_script_num(&mut s, t_challenge as i64)?;
    s.push(OP_CHECKSEQUENCEVERIFY);
    s.push(OP_DROP);
    append_committee(&mut s, setup_pks)?;
    push(&mut s, operator_pk)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    append_committee(&mut s, setup_pks)?;
    append_add_disprove(&mut s, claim_pk, operands)?;
    s.push(OP_ENDIF);
    cap_script(s, "assert")
}

fn cap_script(s: Vec<u8>, name: &str) -> Result<Vec<u8>, BitvmError> {
    if s.len() > MAX_STANDARD_P2WSH_SCRIPT_SIZE {
        return Err(BitvmError::Script(format!(
            "{name} script {} exceeds standard P2WSH size {MAX_STANDARD_P2WSH_SCRIPT_SIZE}",
            s.len()
        )));
    }
    let ops = script_op_count(&s)?;
    if ops > MAX_OPS_PER_SCRIPT {
        return Err(BitvmError::Script(format!(
            "{name} script {ops} ops exceeds MAX_OPS_PER_SCRIPT {MAX_OPS_PER_SCRIPT}"
        )));
    }
    Ok(s)
}

/// Count non-push opcodes the way Bitcoin Core does for P2WSH.
/// Opcodes `> OP_16` count, including in unexecuted branches.
pub fn script_op_count(script: &[u8]) -> Result<usize, BitvmError> {
    let mut pc = 0usize;
    let mut ops = 0usize;
    while pc < script.len() {
        let op = script[pc];
        pc += 1;
        if op <= 75 || op == OP_PUSHDATA1 || op == OP_PUSHDATA2 || op == OP_PUSHDATA4 {
            let len = if op <= 75 {
                op as usize
            } else if op == OP_PUSHDATA1 {
                if pc >= script.len() {
                    return Err(BitvmError::Script("truncated PUSHDATA1".into()));
                }
                let n = script[pc] as usize;
                pc += 1;
                n
            } else if op == OP_PUSHDATA2 {
                if pc + 1 >= script.len() {
                    return Err(BitvmError::Script("truncated PUSHDATA2".into()));
                }
                let n = u16::from_le_bytes([script[pc], script[pc + 1]]) as usize;
                pc += 2;
                n
            } else {
                if pc + 3 >= script.len() {
                    return Err(BitvmError::Script("truncated PUSHDATA4".into()));
                }
                let n = u32::from_le_bytes([
                    script[pc],
                    script[pc + 1],
                    script[pc + 2],
                    script[pc + 3],
                ]) as usize;
                pc += 4;
                n
            };
            if pc + len > script.len() {
                return Err(BitvmError::Script("truncated push".into()));
            }
            pc += len;
        }
        if op > OP_16 {
            ops += 1;
        }
    }
    Ok(ops)
}

fn append_open_bit(s: &mut Vec<u8>, hash0: &[u8; 32], hash1: &[u8; 32]) -> Result<(), BitvmError> {
    s.push(OP_SIZE);
    push_script_num(s, 32)?;
    s.push(OP_EQUALVERIFY);
    s.push(OP_SHA256);
    s.push(OP_DUP);
    push(s, hash0)?;
    s.push(OP_EQUAL);
    s.push(OP_IF);
    s.push(OP_DROP);
    s.push(OP_0);
    s.push(OP_ELSE);
    push(s, hash1)?;
    s.push(OP_EQUALVERIFY);
    s.push(OP_1);
    s.push(OP_ENDIF);
    Ok(())
}

fn append_verify_and_drop_bits(
    s: &mut Vec<u8>,
    claim_pk: &LamportPublic,
) -> Result<(), BitvmError> {
    for bit in 0..CLAIM_BITS {
        append_open_bit(s, claim_pk.hash(bit, 0), claim_pk.hash(bit, 1))?;
        s.push(OP_DROP);
    }
    Ok(())
}

fn append_recombine(
    s: &mut Vec<u8>,
    claim_pk: &LamportPublic,
    start: usize,
    nbits: usize,
) -> Result<(), BitvmError> {
    append_open_bit(s, claim_pk.hash(start, 0), claim_pk.hash(start, 1))?;
    for bit in 1..nbits {
        s.push(OP_TOALTSTACK);
        let idx = start + bit;
        append_open_bit(s, claim_pk.hash(idx, 0), claim_pk.hash(idx, 1))?;
        s.push(OP_FROMALTSTACK);
        s.push(OP_DUP);
        s.push(OP_ADD);
        s.push(OP_SWAP);
        s.push(OP_ADD);
    }
    s.push(OP_TOALTSTACK);
    Ok(())
}

fn append_add_disprove(
    s: &mut Vec<u8>,
    claim_pk: &LamportPublic,
    operands: BoundOperands,
) -> Result<(), BitvmError> {
    // Preimages sit on the stack after the committee signatures are consumed.
    // Open `c` first, then add the setup constants.
    append_recombine(s, claim_pk, 0, C_BITS)?;
    push_script_num(s, operands.a as i64)?;
    push_script_num(s, operands.b as i64)?;
    s.push(OP_ADD);
    s.push(OP_FROMALTSTACK);
    s.push(OP_NUMEQUAL);
    s.push(OP_NOT);
    Ok(())
}

pub fn p2wsh_spk(witness_script: &[u8]) -> Vec<u8> {
    p2wsh_script_pubkey(&sha256(witness_script))
}
