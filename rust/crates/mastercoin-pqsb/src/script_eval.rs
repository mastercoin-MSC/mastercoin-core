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

use mastercoin_tx::crypto::verify_ecdsa_der;
use mastercoin_wire::hash::{hash160, ripemd160};

use crate::error::PqsbError;
use crate::script::{
    OP_0, OP_1, OP_2DROP, OP_2OVER, OP_3DUP, OP_ABS, OP_ADD, OP_BOOLOR, OP_CHECKSIG,
    OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_NIP,
    OP_OVER, OP_PICK, OP_RIPEMD160, OP_ROLL, OP_ROT, OP_SIZE, OP_SUB, OP_VERIFY,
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

/// Canonical minimal `CScriptNum` serialization (`SCRIPT_VERIFY_MINIMALDATA`).
/// `0` encodes as the empty byte vector `[]`.
pub fn encode_minimal_scriptnum(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let neg = value < 0;
    let mut absval = value.unsigned_abs();
    let mut out = Vec::with_capacity(9);
    while absval > 0 {
        out.push((absval & 0xff) as u8);
        absval >>= 8;
    }
    if (out[out.len() - 1] & 0x80) != 0 {
        out.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        let last = out.len() - 1;
        out[last] |= 0x80;
    }
    out
}

/// Strict `CScriptNum` deserialization (`fRequireMinimal = true`, `nMaxNumSize = 4`),
/// matching Bitcoin Core's SegWit `MINIMALDATA` integer decoding.
pub fn decode_minimal_scriptnum(bytes: &[u8]) -> Result<i64, PqsbError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if bytes.len() > 4 {
        return Err(err("CScriptNum exceeds 4-byte limit"));
    }
    let last = bytes[bytes.len() - 1];
    // Reject unnecessary leading zero/sign-only trailing byte (including negative zero [0x80]).
    if (last & 0x7f) == 0 && (bytes.len() == 1 || (bytes[bytes.len() - 2] & 0x80) == 0) {
        return Err(err("non-minimal CScriptNum encoding (MINIMALDATA)"));
    }
    let mut result: i64 = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        result |= (b as i64) << (8 * idx);
    }
    if (last & 0x80) != 0 {
        result &= !(0x80i64 << (8 * (bytes.len() - 1)));
        result = -result;
    }
    Ok(result)
}

/// Verify a SegWit v0 (`P2WSH` / `P2SH-P2WSH`) ECDSA signature under
/// `STRICTENC | DERSIG | LOW_S | NULLFAIL | WITNESS_PUBKEYTYPE`.
fn check_segwit_ecdsa_sig(sig_with_hashtype: &[u8], pubkey: &[u8], digest: &[u8; 32]) -> Result<bool, PqsbError> {
    // BIP 141 WITNESS_PUBKEYTYPE: only 33-byte compressed SEC1 pubkeys are valid in SegWit v0.
    if pubkey.len() != 33 || (pubkey[0] != 0x02 && pubkey[0] != 0x03) {
        return Err(err("WITNESS_PUBKEYTYPE violation: pubkey must be 33-byte compressed"));
    }
    let mut pk33 = [0u8; 33];
    pk33.copy_from_slice(pubkey);
    if sig_with_hashtype.is_empty() {
        // Empty signature evaluates to false without triggering NULLFAIL,
        // though CHECKSIGVERIFY / final cleanstack truthiness will fail it.
        return Ok(false);
    }
    let (&hashtype, der) = sig_with_hashtype
        .split_last()
        .ok_or_else(|| err("empty signature"))?;
    // PQSB-SegWit digests in `chained_digests` are SIGHASH_ALL (0x01).
    if hashtype != 0x01 {
        return Err(err("STRICTENC/sighash: expected SIGHASH_ALL (0x01)"));
    }
    let ok = verify_ecdsa_der(&pk33, digest, der)
        .map_err(|e| err(&format!("STRICTENC/LOW_S DER error: {e}")))?;
    if !ok {
        // BIP 146 NULLFAIL: non-empty signature that fails verification aborts script immediately.
        return Err(err("NULLFAIL: non-empty ECDSA signature failed verification"));
    }
    Ok(true)
}

/// Execute a SegWit v0 (`P2WSH` / `P2SH-P2WSH`) witness script — including the
/// full 2,526-byte, 201-op `PQSB-SegWit` construction — against `witness_items`
/// and the `h+1` chained BIP 143 `SIGHASH_ALL` digests (`z_0..z_h`), enforcing
/// `MINIMALDATA`, `DERSIG`, `LOW_S`, `STRICTENC`, `NULLFAIL`,
/// `WITNESS_PUBKEYTYPE`, and `CLEANSTACK`.
pub fn eval_segwit_witness_script(
    script: &[u8],
    witness_items: &[Vec<u8>],
    chained_digests: &[[u8; 32]],
) -> Result<bool, PqsbError> {
    if chained_digests.is_empty() {
        return Err(err("chained_digests must contain at least z_0"));
    }
    let mut stack: Vec<Vec<u8>> = witness_items.to_vec();
    let mut sep_idx = 0usize;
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
                let payload = &script[i..i + len];
                // MINIMALDATA push check: 1-byte pushes of 1..=16 or 0x81 must use OP_1..OP_16 / OP_1NEGATE.
                if len == 1 && ((1..=16).contains(&payload[0]) || payload[0] == 0x81) {
                    return Err(err("non-minimal 1-byte push (MINIMALDATA)"));
                }
                stack.push(payload.to_vec());
                i += len;
            }
            0x4c | 0x4d | 0x4e => {
                let (len, adv) = read_push_len(script, i, op)?;
                if (op == 0x4c && len <= 0x4b)
                    || (op == 0x4d && len <= 0xff)
                    || (op == 0x4e && len <= 0xffff)
                {
                    return Err(err("non-minimal PUSHDATA opcode (MINIMALDATA)"));
                }
                i += adv;
                if i + len > script.len() {
                    return Err(err("truncated PUSHDATA"));
                }
                stack.push(script[i..i + len].to_vec());
                i += len;
            }
            OP_0 => stack.push(Vec::new()),
            0x4f => stack.push(vec![0x81]), // OP_1NEGATE
            0x51..=0x60 => {
                let n = (op - 0x50) as i64;
                stack.push(encode_minimal_scriptnum(n));
            }
            OP_DUP => {
                let top = stack.last().ok_or_else(|| err("DUP underflow"))?.clone();
                stack.push(top);
            }
            OP_3DUP => {
                if stack.len() < 3 {
                    return Err(err("3DUP underflow"));
                }
                let tail = stack[stack.len() - 3..].to_vec();
                stack.extend(tail);
            }
            OP_2DROP => {
                if stack.len() < 2 {
                    return Err(err("2DROP underflow"));
                }
                stack.truncate(stack.len() - 2);
            }
            OP_2OVER => {
                if stack.len() < 4 {
                    return Err(err("2OVER underflow"));
                }
                let pair = stack[stack.len() - 4..stack.len() - 2].to_vec();
                stack.extend(pair);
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
            OP_ROT => {
                if stack.len() < 3 {
                    return Err(err("ROT underflow"));
                }
                let idx = stack.len() - 3;
                let item = stack.remove(idx);
                stack.push(item);
            }
            OP_PICK | OP_ROLL => {
                let n_bytes = stack.pop().ok_or_else(|| err("PICK/ROLL index underflow"))?;
                let n = decode_minimal_scriptnum(&n_bytes)?;
                if n < 0 || (n as usize) >= stack.len() {
                    return Err(err("PICK/ROLL depth out of range"));
                }
                let target = stack.len() - 1 - (n as usize);
                if op == OP_PICK {
                    let v = stack[target].clone();
                    stack.push(v);
                } else {
                    let v = stack.remove(target);
                    stack.push(v);
                }
            }
            OP_SIZE => {
                let len = stack.last().ok_or_else(|| err("SIZE underflow"))?.len() as i64;
                stack.push(encode_minimal_scriptnum(len));
            }
            OP_EQUAL => {
                let b = stack.pop().ok_or_else(|| err("EQUAL underflow"))?;
                let a = stack.pop().ok_or_else(|| err("EQUAL underflow"))?;
                stack.push(if a == b { vec![1] } else { Vec::new() });
            }
            OP_EQUALVERIFY => {
                let b = stack.pop().ok_or_else(|| err("EQUALVERIFY underflow"))?;
                let a = stack.pop().ok_or_else(|| err("EQUALVERIFY underflow"))?;
                if a != b {
                    return Ok(false);
                }
            }
            OP_VERIFY => {
                let top = stack.pop().ok_or_else(|| err("VERIFY underflow"))?;
                if !is_truthy(&top) {
                    return Ok(false);
                }
            }
            OP_BOOLOR => {
                let b = stack.pop().ok_or_else(|| err("BOOLOR underflow"))?;
                let a = stack.pop().ok_or_else(|| err("BOOLOR underflow"))?;
                let v = is_truthy(&a) || is_truthy(&b);
                stack.push(if v { vec![1] } else { Vec::new() });
            }
            OP_ADD | OP_SUB => {
                let b_raw = stack.pop().ok_or_else(|| err("ADD/SUB underflow"))?;
                let a_raw = stack.pop().ok_or_else(|| err("ADD/SUB underflow"))?;
                let a = decode_minimal_scriptnum(&a_raw)?;
                let b = decode_minimal_scriptnum(&b_raw)?;
                let res = if op == OP_ADD { a + b } else { a - b };
                stack.push(encode_minimal_scriptnum(res));
            }
            OP_ABS => {
                let a_raw = stack.pop().ok_or_else(|| err("ABS underflow"))?;
                let a = decode_minimal_scriptnum(&a_raw)?;
                stack.push(encode_minimal_scriptnum(a.abs()));
            }
            OP_RIPEMD160 => {
                let top = stack.pop().ok_or_else(|| err("RIPEMD160 underflow"))?;
                stack.push(ripemd160(&top).to_vec());
            }
            OP_HASH160 => {
                let top = stack.pop().ok_or_else(|| err("HASH160 underflow"))?;
                stack.push(hash160(&top).to_vec());
            }
            OP_CODESEPARATOR => {
                sep_idx += 1;
                if sep_idx >= chained_digests.len() {
                    return Err(err("OP_CODESEPARATOR exceeded supplied digest chain"));
                }
            }
            OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                let pubkey = stack.pop().ok_or_else(|| err("CHECKSIG pubkey underflow"))?;
                let sig = stack.pop().ok_or_else(|| err("CHECKSIG sig underflow"))?;
                let ok = check_segwit_ecdsa_sig(&sig, &pubkey, &chained_digests[sep_idx])?;
                if op == OP_CHECKSIGVERIFY {
                    if !ok {
                        return Ok(false);
                    }
                } else {
                    stack.push(if ok { vec![1] } else { Vec::new() });
                }
            }
            other => {
                return Err(err(&format!(
                    "opcode {other:#04x} is outside the supported SegWit script subset"
                )));
            }
        }
        if stack.len() > 1000 {
            return Err(err("stack exceeds 1000 elements"));
        }
    }
    Ok(stack.len() == 1 && is_truthy(&stack[0]))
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
