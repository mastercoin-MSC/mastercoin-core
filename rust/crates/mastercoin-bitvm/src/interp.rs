//! Consensus-oriented Bitcoin Script interpreter for the opcodes this slice uses.
//!
//! This is a local checker. The proof that matters is execution on Bitcoin Core
//! regtest. The interpreter exists so `cargo test` can still reject bad witnesses
//! when no node is on PATH.

use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::tx::Transaction;

use crate::error::BitvmError;
use crate::opcodes::*;
use crate::opcodes::MAX_PUBKEYS_PER_MULTISIG;

pub struct TxContext<'a> {
    pub tx: &'a Transaction,
    pub input_index: usize,
    pub amount_sats: u64,
    pub script_code: &'a [u8],
    pub verify_sig: &'a dyn Fn(&[u8], &[u8], &[u8; 32]) -> bool,
    pub sighash: [u8; 32],
}

pub fn execute(script: &[u8], stack: &mut Vec<Vec<u8>>, ctx: &TxContext<'_>) -> Result<(), BitvmError> {
    if script.len() > MAX_SCRIPT_SIZE {
        return Err(BitvmError::Script("script too large".into()));
    }
    let mut pc = 0usize;
    let mut exec = Vec::new();
    let mut alt: Vec<Vec<u8>> = Vec::new();
    while pc < script.len() {
        let op = script[pc];
        pc += 1;
        let skipping = exec.iter().any(|v| !*v);
        if op <= 75 || op == OP_PUSHDATA1 || op == OP_PUSHDATA2 {
            let (data, next) = read_push(script, pc - 1)?;
            pc = next;
            if !skipping {
                if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
                    return Err(BitvmError::Script("push too large".into()));
                }
                stack.push(data);
            }
            continue;
        }
        match op {
            OP_IF | OP_NOTIF => {
                if skipping {
                    exec.push(false);
                } else {
                    let v = cast_bool(&pop(stack)?);
                    exec.push(if op == OP_NOTIF { !v } else { v });
                }
            }
            OP_ELSE => {
                let last = exec
                    .last_mut()
                    .ok_or_else(|| BitvmError::Script("OP_ELSE without OP_IF".into()))?;
                *last = !*last;
            }
            OP_ENDIF => {
                exec.pop()
                    .ok_or_else(|| BitvmError::Script("OP_ENDIF without OP_IF".into()))?;
            }
            _ if skipping => {}
            OP_0 => stack.push(Vec::new()),
            x if (OP_1..=OP_16).contains(&x) => stack.push(vec![x - OP_1 + 1]),
            OP_1NEGATE => stack.push(vec![0x81]),
            OP_DUP => {
                let a = top(stack)?.clone();
                stack.push(a);
            }
            OP_DROP => {
                pop(stack)?;
            }
            OP_SWAP => {
                let a = pop(stack)?;
                let b = pop(stack)?;
                stack.push(a);
                stack.push(b);
            }
            OP_OVER => {
                if stack.len() < 2 {
                    return Err(BitvmError::Script("OP_OVER underflow".into()));
                }
                stack.push(stack[stack.len() - 2].clone());
            }
            OP_ROT => {
                let a = pop(stack)?;
                let b = pop(stack)?;
                let c = pop(stack)?;
                stack.push(b);
                stack.push(a);
                stack.push(c);
            }
            OP_NIP => {
                let a = pop(stack)?;
                pop(stack)?;
                stack.push(a);
            }
            OP_VERIFY => {
                if !cast_bool(&pop(stack)?) {
                    return Err(BitvmError::Script("OP_VERIFY failed".into()));
                }
            }
            OP_EQUAL => {
                let a = pop(stack)?;
                let b = pop(stack)?;
                stack.push(if a == b { vec![1] } else { Vec::new() });
            }
            OP_EQUALVERIFY => {
                let a = pop(stack)?;
                let b = pop(stack)?;
                if a != b {
                    return Err(BitvmError::Script("OP_EQUALVERIFY failed".into()));
                }
            }
            OP_NOT => {
                let n = script_num(&pop(stack)?)?;
                stack.push(encode_num(if n == 0 { 1 } else { 0 }));
            }
            OP_BOOLAND => {
                let a = script_num(&pop(stack)?)?;
                let b = script_num(&pop(stack)?)?;
                stack.push(encode_num(if a != 0 && b != 0 { 1 } else { 0 }));
            }
            OP_BOOLOR => {
                let a = script_num(&pop(stack)?)?;
                let b = script_num(&pop(stack)?)?;
                stack.push(encode_num(if a != 0 || b != 0 { 1 } else { 0 }));
            }
            OP_NUMEQUAL => {
                let a = script_num(&pop(stack)?)?;
                let b = script_num(&pop(stack)?)?;
                stack.push(encode_num(if a == b { 1 } else { 0 }));
            }
            OP_NUMEQUALVERIFY => {
                let a = script_num(&pop(stack)?)?;
                let b = script_num(&pop(stack)?)?;
                if a != b {
                    return Err(BitvmError::Script("OP_NUMEQUALVERIFY failed".into()));
                }
            }
            OP_LESSTHAN => bin_cmp(stack, |a, b| a < b)?,
            OP_GREATERTHAN => bin_cmp(stack, |a, b| a > b)?,
            OP_LESSTHANOREQUAL => bin_cmp(stack, |a, b| a <= b)?,
            OP_GREATERTHANOREQUAL => bin_cmp(stack, |a, b| a >= b)?,
            OP_ADD => bin_arith(stack, |a, b| a + b)?,
            OP_SUB => bin_arith(stack, |a, b| a - b)?,
            OP_1ADD => {
                let a = script_num(&pop(stack)?)?;
                stack.push(encode_num(a + 1));
            }
            OP_1SUB => {
                let a = script_num(&pop(stack)?)?;
                stack.push(encode_num(a - 1));
            }
            OP_SHA256 => {
                let a = pop(stack)?;
                stack.push(sha256(&a).to_vec());
            }
            OP_HASH256 => {
                let a = pop(stack)?;
                stack.push(sha256d(&a).to_vec());
            }
            OP_HASH160 => {
                let a = pop(stack)?;
                stack.push(hash160(&a).to_vec());
            }
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                let ok = eval_checkmultisig(stack, ctx)?;
                if op == OP_CHECKMULTISIGVERIFY {
                    if !ok {
                        return Err(BitvmError::Script(
                            "OP_CHECKMULTISIGVERIFY failed".into(),
                        ));
                    }
                } else {
                    stack.push(if ok { vec![1] } else { Vec::new() });
                }
            }
            OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                let pk = pop(stack)?;
                let sig = pop(stack)?;
                let ok = if sig.is_empty() {
                    false
                } else {
                    (ctx.verify_sig)(&pk, &sig, &ctx.sighash)
                };
                if op == OP_CHECKSIGVERIFY {
                    if !ok {
                        return Err(BitvmError::Script("OP_CHECKSIGVERIFY failed".into()));
                    }
                } else {
                    stack.push(if ok { vec![1] } else { Vec::new() });
                }
            }
            OP_CHECKSEQUENCEVERIFY => {
                let arg = script_num(top(stack)?)?;
                check_csv(ctx, arg)?;
            }
            OP_CHECKLOCKTIMEVERIFY => {
                let arg = script_num(top(stack)?)?;
                check_cltv(ctx, arg)?;
            }
            0x6b => {
                alt.push(pop(stack)?);
            }
            0x6c => {
                stack.push(
                    alt.pop()
                        .ok_or_else(|| BitvmError::Script("altstack underflow".into()))?,
                );
            }
            0x79 => {
                let n = script_num(&pop(stack)?)? as usize;
                if n >= stack.len() {
                    return Err(BitvmError::Script("OP_PICK out of range".into()));
                }
                stack.push(stack[stack.len() - 1 - n].clone());
            }
            0x7a => {
                let n = script_num(&pop(stack)?)? as usize;
                if n >= stack.len() {
                    return Err(BitvmError::Script("OP_ROLL out of range".into()));
                }
                let idx = stack.len() - 1 - n;
                let item = stack.remove(idx);
                stack.push(item);
            }
            other => {
                return Err(BitvmError::Script(format!(
                    "unsupported opcode 0x{other:02x}"
                )));
            }
        }
        if stack.len() + alt.len() > MAX_STACK_SIZE {
            return Err(BitvmError::Script("stack overflow".into()));
        }
    }
    if !exec.is_empty() {
        return Err(BitvmError::Script("unterminated OP_IF".into()));
    }
    Ok(())
}

pub fn script_success(stack: &[Vec<u8>]) -> bool {
    stack.last().map(|v| cast_bool(v)).unwrap_or(false)
}

fn eval_checkmultisig(stack: &mut Vec<Vec<u8>>, ctx: &TxContext<'_>) -> Result<bool, BitvmError> {
    let n = script_num(&pop(stack)?)?;
    if n < 0 || n > MAX_PUBKEYS_PER_MULTISIG {
        return Err(BitvmError::Script("CHECKMULTISIG pubkey count".into()));
    }
    let n = n as usize;
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        keys.push(pop(stack)?);
    }
    keys.reverse();
    let m = script_num(&pop(stack)?)?;
    if m < 0 || m as usize > n {
        return Err(BitvmError::Script("CHECKMULTISIG signature count".into()));
    }
    let m = m as usize;
    let mut sigs = Vec::with_capacity(m);
    for _ in 0..m {
        sigs.push(pop(stack)?);
    }
    sigs.reverse();
    let dummy = pop(stack)?;
    if !dummy.is_empty() {
        return Err(BitvmError::Script("CHECKMULTISIG dummy must be empty".into()));
    }
    let mut ikey = 0usize;
    let mut isig = 0usize;
    while isig < m {
        if ikey >= n {
            return Ok(false);
        }
        let sig = &sigs[isig];
        let key = &keys[ikey];
        let matched = !sig.is_empty() && (ctx.verify_sig)(key, sig, &ctx.sighash);
        if matched {
            isig += 1;
        }
        ikey += 1;
        if m - isig > n - ikey {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_csv(ctx: &TxContext<'_>, arg: i64) -> Result<(), BitvmError> {
    if arg < 0 {
        return Err(BitvmError::Script("CSV negative".into()));
    }
    if ctx.tx.version < 2 {
        return Err(BitvmError::Script("CSV requires tx version >= 2".into()));
    }
    let seq = ctx.tx.inputs[ctx.input_index].sequence;
    if seq & 0x8000_0000 != 0 {
        return Err(BitvmError::Script("CSV disabled by sequence".into()));
    }
    let lock = (arg as u32) & 0x0000_ffff;
    let seq_lock = seq & 0x0000_ffff;
    if seq_lock < lock {
        return Err(BitvmError::Script("CSV lock not satisfied".into()));
    }
    Ok(())
}

fn check_cltv(ctx: &TxContext<'_>, arg: i64) -> Result<(), BitvmError> {
    if arg < 0 {
        return Err(BitvmError::Script("CLTV negative".into()));
    }
    if (ctx.tx.lock_time as i64) < arg {
        return Err(BitvmError::Script("CLTV lock not satisfied".into()));
    }
    if ctx.tx.inputs[ctx.input_index].sequence == 0xffff_ffff {
        return Err(BitvmError::Script("CLTV sequence finalized".into()));
    }
    Ok(())
}

fn read_push(script: &[u8], start: usize) -> Result<(Vec<u8>, usize), BitvmError> {
    let op = script[start];
    let mut pc = start + 1;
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
        return Err(BitvmError::Script("not a push".into()));
    };
    if pc + len > script.len() {
        return Err(BitvmError::Script("truncated push".into()));
    }
    Ok((script[pc..pc + len].to_vec(), pc + len))
}

fn pop(stack: &mut Vec<Vec<u8>>) -> Result<Vec<u8>, BitvmError> {
    stack
        .pop()
        .ok_or_else(|| BitvmError::Script("stack underflow".into()))
}

fn top(stack: &[Vec<u8>]) -> Result<&Vec<u8>, BitvmError> {
    stack
        .last()
        .ok_or_else(|| BitvmError::Script("stack underflow".into()))
}

fn cast_bool(v: &[u8]) -> bool {
    for (i, b) in v.iter().enumerate() {
        if *b != 0 {
            if i == v.len() - 1 && *b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

fn script_num(v: &[u8]) -> Result<i64, BitvmError> {
    if v.len() > 4 {
        return Err(BitvmError::Script("script number overflow".into()));
    }
    if v.is_empty() {
        return Ok(0);
    }
    let mut n: i64 = 0;
    for (i, b) in v.iter().enumerate() {
        n |= (*b as i64) << (8 * i);
    }
    if v.last().copied().unwrap_or(0) & 0x80 != 0 {
        n &= !(0x80i64 << (8 * (v.len() - 1)));
        n = -n;
    }
    Ok(n)
}

fn encode_num(n: i64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let neg = n < 0;
    let mut v = if neg { -n } else { n } as u64;
    let mut out = Vec::new();
    while v > 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    if out.last().copied().unwrap_or(0) & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

fn bin_cmp(stack: &mut Vec<Vec<u8>>, f: impl Fn(i64, i64) -> bool) -> Result<(), BitvmError> {
    let b = script_num(&pop(stack)?)?;
    let a = script_num(&pop(stack)?)?;
    stack.push(encode_num(if f(a, b) { 1 } else { 0 }));
    Ok(())
}

fn bin_arith(stack: &mut Vec<Vec<u8>>, f: impl Fn(i64, i64) -> i64) -> Result<(), BitvmError> {
    let b = script_num(&pop(stack)?)?;
    let a = script_num(&pop(stack)?)?;
    stack.push(encode_num(f(a, b)));
    Ok(())
}
