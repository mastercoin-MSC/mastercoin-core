//! A minimal Bitcoin Script interpreter covering exactly the opcode
//! subsets this crate emits (schedule v0 and the section 6.4
//! schedule). It exists so tests (and the off-chain verifier mirror)
//! can execute a built witness script against a candidate witness
//! without a running `omnicored`.
//!
//! The schedule-6.4 subset needs real CHECKSIG semantics: with an
//! [`EvalContext`], `OP_CHECKSIG`/`OP_CHECKSIGVERIFY` compute the
//! BIP 143 sighash over the scriptCode suffix after the most
//! recently executed OP_CODESEPARATOR (via the workspace's
//! `mastercoin-tx` implementation) and verify the strict-DER,
//! low-s signature with `mastercoin-tx`'s secp256k1 verifier -- the
//! same checks stock P2WSH execution applies under its mandatory
//! flags. A script-evaluation failure here is therefore evidence
//! about consensus behaviour, not only about the mirror.
//!
//! Boundaries, stated plainly: this is test-support tooling, not a
//! consensus interpreter. Unknown opcodes fail closed. Only
//! SIGHASH_ALL signatures verify (any other hash-type byte makes the
//! check push false): the honest witness uses SIGHASH_ALL
//! everywhere, the committed Sigma byte string fixes it for the
//! openings, and the paper's Lemma-1 correction already prices
//! exotic hash types in `T` for the on-chain relaxed predicate --
//! this mirror is conservative (it never accepts a witness for a
//! reason the chain would not, via a hash type it does not model).
//! The regtest differential against stock Script execution in
//! `omnicored` remains Gate 1 work.

use mastercoin_tx::crypto::verify_ecdsa_der_sec1;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::hash::{hash160, ripemd160};
use mastercoin_wire::tx::Transaction;

use crate::error::PqsbError;
use crate::script::{
    OP_0, OP_1, OP_2DROP, OP_ABS, OP_ADD, OP_BOOLOR, OP_CHECKSIG, OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_NIP, OP_OVER, OP_PICK, OP_RIPEMD160,
    OP_ROLL, OP_SIZE, OP_SUB, OP_VERIFY,
};

/// Bitcoin truthiness for a stack item (`CastToBool`): false iff every
/// byte is zero except possibly a final 0x80 ("negative zero").
pub fn is_truthy(item: &[u8]) -> bool {
    for (i, &b) in item.iter().enumerate() {
        if b != 0 {
            if i == item.len() - 1 && b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

fn err(m: &str) -> PqsbError {
    PqsbError::InvalidWitness(format!("script evaluation failed: {m}"))
}

/// Transaction context for CHECKSIG evaluation: everything BIP 143
/// needs beyond the script itself.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    pub tx: &'a Transaction,
    pub input_index: usize,
    pub amount_sats: u64,
}

/// Decode a Script number operand the consensus way for arithmetic
/// and stack-depth opcodes: little-endian sign-magnitude, at most
/// 4 bytes (`CScriptNum` default). Longer operands are an error.
pub fn decode_script_num(item: &[u8]) -> Result<i64, PqsbError> {
    if item.len() > 4 {
        return Err(err("script number operand exceeds 4 bytes"));
    }
    if item.is_empty() {
        return Ok(0);
    }
    let mut v = 0i64;
    for (i, &b) in item.iter().enumerate() {
        let byte = if i == item.len() - 1 { b & 0x7f } else { b };
        v |= (byte as i64) << (8 * i);
    }
    if item[item.len() - 1] & 0x80 != 0 {
        v = -v;
    }
    Ok(v)
}

/// Minimal little-endian sign-magnitude encoding of a value, as
/// arithmetic opcodes produce (empty for zero).
pub fn encode_script_num(v: i64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let neg = v < 0;
    let mut abs = v.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// Execute `script` with `witness_items` pre-pushed (item 0 deepest,
/// last item on top), as P2WSH execution does, without a transaction
/// context. CHECKSIG-family opcodes fail closed in this mode.
pub fn eval_witness_script(script: &[u8], witness_items: &[Vec<u8>]) -> Result<bool, PqsbError> {
    eval_witness_script_ctx(script, witness_items, None)
}

/// Execute with an optional transaction context for CHECKSIG.
/// Success requires the script to run to completion leaving exactly
/// one truthy item (cleanstack).
pub fn eval_witness_script_ctx(
    script: &[u8],
    witness_items: &[Vec<u8>],
    ctx: Option<&EvalContext<'_>>,
) -> Result<bool, PqsbError> {
    let mut stack: Vec<Vec<u8>> = witness_items.to_vec();
    let mut subscript_start = 0usize;
    let mut digest_cache: Vec<(usize, [u8; 32])> = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            0x01..=0x4b => {
                let len = op as usize;
                if i + len > script.len() {
                    return Err(err("truncated push"));
                }
                stack.push(script[i..i + len].to_vec());
                i += len;
            }
            0x4c..=0x4e => {
                let (len, adv) = read_push_len(script, i, op)?;
                i += adv;
                if i + len > script.len() {
                    return Err(err("truncated PUSHDATA"));
                }
                stack.push(script[i..i + len].to_vec());
                i += len;
            }
            OP_0 => stack.push(Vec::new()),
            0x4f => stack.push(vec![0x81]), // OP_1NEGATE
            OP_1 => stack.push(vec![1]),
            0x52..=0x60 => stack.push(vec![op - 0x50]), // OP_2..OP_16
            OP_HASH160 => {
                let top = stack.pop().ok_or_else(|| err("HASH160 underflow"))?;
                stack.push(hash160(&top).to_vec());
            }
            OP_RIPEMD160 => {
                let top = stack.pop().ok_or_else(|| err("RIPEMD160 underflow"))?;
                stack.push(ripemd160(&top).to_vec());
            }
            OP_SIZE => {
                let top = stack.last().ok_or_else(|| err("SIZE underflow"))?;
                let n = encode_script_num(top.len() as i64);
                stack.push(n);
            }
            OP_OVER => {
                if stack.len() < 2 {
                    return Err(err("OVER underflow"));
                }
                let v = stack[stack.len() - 2].clone();
                stack.push(v);
            }
            OP_NIP => {
                if stack.len() < 2 {
                    return Err(err("NIP underflow"));
                }
                stack.remove(stack.len() - 2);
            }
            OP_2DROP => {
                if stack.len() < 2 {
                    return Err(err("2DROP underflow"));
                }
                stack.truncate(stack.len() - 2);
            }
            OP_PICK | OP_ROLL => {
                let n_item = stack.pop().ok_or_else(|| err("PICK/ROLL underflow"))?;
                let n = decode_script_num(&n_item)?;
                if n < 0 || n as usize >= stack.len() {
                    return Err(err("PICK/ROLL depth out of range"));
                }
                let idx = stack.len() - 1 - n as usize;
                let v = if op == OP_ROLL {
                    stack.remove(idx)
                } else {
                    stack[idx].clone()
                };
                stack.push(v);
            }
            OP_EQUAL | OP_EQUALVERIFY => {
                let b = stack.pop().ok_or_else(|| err("EQUAL underflow"))?;
                let a = stack.pop().ok_or_else(|| err("EQUAL underflow"))?;
                let eq = a == b;
                if op == OP_EQUALVERIFY {
                    if !eq {
                        return Ok(false);
                    }
                } else {
                    stack.push(if eq { vec![1] } else { Vec::new() });
                }
            }
            OP_BOOLOR => {
                let b = stack.pop().ok_or_else(|| err("BOOLOR underflow"))?;
                let a = stack.pop().ok_or_else(|| err("BOOLOR underflow"))?;
                let v = is_truthy(&a) || is_truthy(&b);
                stack.push(if v { vec![1] } else { Vec::new() });
            }
            OP_ADD | OP_SUB => {
                let b = stack.pop().ok_or_else(|| err("arithmetic underflow"))?;
                let a = stack.pop().ok_or_else(|| err("arithmetic underflow"))?;
                let (x, y) = (decode_script_num(&a)?, decode_script_num(&b)?);
                let v = if op == OP_ADD {
                    x.checked_add(y)
                } else {
                    x.checked_sub(y)
                }
                .ok_or_else(|| err("arithmetic overflow"))?;
                stack.push(encode_script_num(v));
            }
            OP_ABS => {
                let a = stack.pop().ok_or_else(|| err("ABS underflow"))?;
                let v = decode_script_num(&a)?
                    .checked_abs()
                    .ok_or_else(|| err("ABS overflow"))?;
                stack.push(encode_script_num(v));
            }
            OP_VERIFY => {
                let top = stack.pop().ok_or_else(|| err("VERIFY underflow"))?;
                if !is_truthy(&top) {
                    return Ok(false);
                }
            }
            OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                let pubkey = stack.pop().ok_or_else(|| err("CHECKSIG underflow"))?;
                let sig = stack.pop().ok_or_else(|| err("CHECKSIG underflow"))?;
                let ok = check_sig(
                    &sig,
                    &pubkey,
                    script,
                    subscript_start,
                    ctx,
                    &mut digest_cache,
                )?;
                if op == OP_CHECKSIGVERIFY {
                    if !ok {
                        return Ok(false);
                    }
                } else {
                    stack.push(if ok { vec![1] } else { Vec::new() });
                }
            }
            OP_CODESEPARATOR => {
                subscript_start = i;
            }
            other => {
                return Err(err(&format!(
                    "opcode {other:#04x} is outside the emitted subset"
                )))
            }
        }
        if stack.len() > 1000 {
            return Err(err("stack exceeds 1000 elements"));
        }
    }
    Ok(stack.len() == 1 && is_truthy(&stack[0]))
}

/// One CHECKSIG evaluation. Empty signature pushes false (consensus).
/// Non-SIGHASH_ALL hash types push false in this mirror (see module
/// docs). Malformed DER / invalid pubkey encodings are script
/// failures, matching the mandatory DERSIG/STRICTENC behaviour for
/// P2WSH spends.
fn check_sig(
    sig: &[u8],
    pubkey: &[u8],
    script: &[u8],
    subscript_start: usize,
    ctx: Option<&EvalContext<'_>>,
    digest_cache: &mut Vec<(usize, [u8; 32])>,
) -> Result<bool, PqsbError> {
    if sig.is_empty() {
        return Ok(false);
    }
    let Some(ctx) = ctx else {
        return Err(err("CHECKSIG without a transaction context"));
    };
    if *sig.last().unwrap() != 0x01 {
        return Ok(false); // only SIGHASH_ALL modeled (module docs)
    }
    let digest = match digest_cache.iter().find(|(s, _)| *s == subscript_start) {
        Some((_, d)) => *d,
        None => {
            let d = bip143_p2wsh_sighash(
                ctx.tx,
                ctx.input_index,
                &script[subscript_start..],
                ctx.amount_sats,
            )
            .map_err(|e| err(&e))?;
            digest_cache.push((subscript_start, d));
            d
        }
    };
    verify_ecdsa_der_sec1(pubkey, &digest, &sig[..sig.len() - 1]).map_err(|e| err(&e))
}

fn read_push_len(script: &[u8], i: usize, op: u8) -> Result<(usize, usize), PqsbError> {
    match op {
        0x4c => {
            if i >= script.len() {
                return Err(err("truncated PUSHDATA1 length"));
            }
            Ok((script[i] as usize, 1))
        }
        0x4d => {
            if i + 2 > script.len() {
                return Err(err("truncated PUSHDATA2 length"));
            }
            Ok((u16::from_le_bytes([script[i], script[i + 1]]) as usize, 2))
        }
        _ => {
            if i + 4 > script.len() {
                return Err(err("truncated PUSHDATA4 length"));
            }
            Ok((
                u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize,
                4,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::SecretPool;
    use crate::params::PuzzleParams;
    use crate::script::{build_prototype_witness_script, CommitmentPool};

    #[test]
    fn truthiness_matches_casttobool() {
        assert!(!is_truthy(&[]));
        assert!(!is_truthy(&[0]));
        assert!(!is_truthy(&[0, 0x80])); // negative zero
        assert!(is_truthy(&[1]));
        assert!(is_truthy(&[0, 1]));
        assert!(is_truthy(&[0x80, 0])); // sign byte only counts last
    }

    #[test]
    fn schedule_v0_accepts_members_and_rejects_strangers() {
        let puzzle = PuzzleParams::prototype_test();
        let secrets = SecretPool::from_seed(&[11u8; 32], puzzle.pool_size).unwrap();
        let pool = CommitmentPool::new_sized(secrets.commitments(), puzzle.pool_size).unwrap();
        let script = build_prototype_witness_script(&pool, &puzzle).unwrap();

        // Valid: three pool openings (order irrelevant to membership).
        let good: Vec<Vec<u8>> = (0..puzzle.positions)
            .map(|i| secrets.scalar(i * 5).to_vec())
            .collect();
        assert_eq!(eval_witness_script(&script, &good), Ok(true));

        // One stranger opening: membership accumulator stays false.
        let mut bad = good.clone();
        bad[1] = vec![0xAA; 32];
        assert_eq!(eval_witness_script(&script, &bad), Ok(false));

        // Too few items: HASH160 underflows (loud error, not a pass).
        assert!(eval_witness_script(&script, &good[..2]).is_err());

        // A tampered script byte in a commitment push rejects.
        let mut tampered = script.clone();
        let pos = tampered
            .windows(20)
            .position(|w| w == pool.commitments[0].as_slice())
            .unwrap();
        tampered[pos] ^= 1;
        let only_first: Vec<Vec<u8>> = (0..puzzle.positions)
            .map(|_| secrets.scalar(0).to_vec())
            .collect();
        assert_eq!(eval_witness_script(&tampered, &only_first), Ok(false));
    }

    #[test]
    fn unknown_opcode_fails_closed() {
        assert!(eval_witness_script(&[0xac], &[]).is_err()); // OP_CHECKSIG
        assert_eq!(eval_witness_script(&[OP_1], &[]), Ok(true));
        assert_eq!(eval_witness_script(&[OP_0], &[]), Ok(false));
    }

    #[test]
    fn script_num_roundtrip_and_arithmetic() {
        for (bytes, v) in [
            (&[][..], 0i64),
            (&[1][..], 1),
            (&[0x81][..], -1),
            (&[0x7f][..], 127),
            (&[0x80, 0x00][..], 128),
            (&[0xff, 0x7f][..], 32767),
            (&[0x00, 0x80, 0x00][..], 32768),
            (&[0xff, 0xff, 0xff, 0x7f][..], 2_147_483_647),
        ] {
            assert_eq!(decode_script_num(bytes).unwrap(), v);
            assert_eq!(encode_script_num(v).as_slice(), bytes);
        }
        assert!(decode_script_num(&[1, 2, 3, 4, 5]).is_err());
        // <2> <3> ADD <5> EQUAL; <3> <10> SUB ABS <7> EQUAL
        let num = |v: i64| encode_script_num(v);
        let mk = |parts: Vec<Vec<u8>>| {
            let mut s = Vec::new();
            for p in parts {
                s.push(p.len() as u8);
                s.extend_from_slice(&p);
            }
            s
        };
        let mut s = mk(vec![num(2), num(3)]);
        s.push(OP_ADD);
        s.extend(mk(vec![num(5)]));
        s.push(OP_EQUAL);
        assert_eq!(eval_witness_script(&s, &[]), Ok(true));
        let mut s = mk(vec![num(3), num(10)]);
        s.push(OP_SUB);
        s.push(OP_ABS);
        s.extend(mk(vec![num(7)]));
        s.push(OP_EQUAL);
        assert_eq!(eval_witness_script(&s, &[]), Ok(true));
    }

    #[test]
    fn pick_roll_and_pool_mechanics() {
        // Witness [a=10, b=20, c=30] (c on top). <2> ROLL brings a
        // to the top -> [b, c, a]; <1> PICK copies c -> [b, c, a, c].
        // Then verify the stack top-down with EQUALVERIFYs and leave
        // b compared-equal as the single top via a final EQUAL.
        let items: Vec<Vec<u8>> = vec![vec![10], vec![20], vec![30]];
        let mut s = Vec::new();
        crate::script::push_script_num(&mut s, 2);
        s.push(OP_ROLL); // [b, c, a]
        crate::script::push_script_num(&mut s, 1);
        s.push(OP_PICK); // [b, c, a, c]
        for expect in [30u8, 10, 30] {
            s.push(1);
            s.push(expect);
            s.push(OP_EQUALVERIFY);
        }
        // Stack is now [b]; finish cleanstack-true iff b == 20.
        s.push(1);
        s.push(20);
        s.push(OP_EQUAL);
        assert_eq!(eval_witness_script(&s, &items), Ok(true));
        // Out-of-range and negative depths fail, never pass.
        let mut bad = vec![0x55, OP_ROLL]; // OP_5 ROLL on a 3-stack
        assert!(eval_witness_script(&bad, &items).is_err());
        bad = vec![0x4f, OP_PICK]; // OP_1NEGATE PICK
        assert!(eval_witness_script(&bad, &items).is_err());
        // SIZE + 2DROP: [x] SIZE <1> EQUALVERIFY 2DROP needs a pair.
        let mut s2 = vec![OP_SIZE];
        crate::script::push_script_num(&mut s2, 1);
        s2.push(OP_EQUALVERIFY); // consumes size and 1, leaves [x]
        s2.push(1);
        s2.push(10);
        s2.push(OP_EQUAL);
        assert_eq!(eval_witness_script(&s2, &[vec![10]]), Ok(true));
    }
}
