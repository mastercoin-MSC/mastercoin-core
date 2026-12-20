//! A minimal Bitcoin Script interpreter covering exactly the opcode
//! subset schedule v0 emits. It exists so tests (and the off-chain
//! verifier mirror) can execute a built witness script against a
//! candidate witness without a running `omnicored`.
//!
//! This is test-support tooling, not a consensus interpreter: unknown
//! opcodes fail closed, numbers are the Bitcoin truthiness rule (empty
//! or all-zero-with-sign-bit-clear is false), and limits mirror the
//! standardness ceilings the builder already enforces. The regtest
//! differential against stock Script execution is Gate 1 work.

use mastercoin_wire::hash::hash160;

use crate::error::PqsbError;
use crate::script::{
    OP_0, OP_1, OP_BOOLOR, OP_CODESEPARATOR, OP_EQUAL, OP_HASH160, OP_NIP, OP_OVER, OP_VERIFY,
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

/// Execute `script` with `witness_items` pre-pushed (item 0 deepest,
/// last item on top), as P2WSH execution does. Success requires the
/// script to run to completion leaving exactly one truthy item
/// (cleanstack), matching the shape schedule v0 produces.
pub fn eval_witness_script(script: &[u8], witness_items: &[Vec<u8>]) -> Result<bool, PqsbError> {
    let mut stack: Vec<Vec<u8>> = witness_items.to_vec();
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
            0x4c | 0x4d | 0x4e => {
                let (len, adv) = read_push_len(script, i, op)?;
                i += adv;
                if i + len > script.len() {
                    return Err(err("truncated PUSHDATA"));
                }
                stack.push(script[i..i + len].to_vec());
                i += len;
            }
            OP_0 => stack.push(Vec::new()),
            OP_1 => stack.push(vec![1]),
            OP_HASH160 => {
                let top = stack.pop().ok_or_else(|| err("HASH160 underflow"))?;
                stack.push(hash160(&top).to_vec());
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
            OP_EQUAL => {
                let b = stack.pop().ok_or_else(|| err("EQUAL underflow"))?;
                let a = stack.pop().ok_or_else(|| err("EQUAL underflow"))?;
                stack.push(if a == b { vec![1] } else { Vec::new() });
            }
            OP_BOOLOR => {
                let b = stack.pop().ok_or_else(|| err("BOOLOR underflow"))?;
                let a = stack.pop().ok_or_else(|| err("BOOLOR underflow"))?;
                let v = is_truthy(&a) || is_truthy(&b);
                stack.push(if v { vec![1] } else { Vec::new() });
            }
            OP_VERIFY => {
                let top = stack.pop().ok_or_else(|| err("VERIFY underflow"))?;
                if !is_truthy(&top) {
                    return Ok(false);
                }
            }
            OP_CODESEPARATOR => {} // execution no-op; defines sighash suffixes
            other => {
                return Err(err(&format!(
                    "opcode {other:#04x} is outside the schedule-v0 subset"
                )))
            }
        }
        if stack.len() > 1000 {
            return Err(err("stack exceeds 1000 elements"));
        }
    }
    Ok(stack.len() == 1 && is_truthy(&stack[0]))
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
}
