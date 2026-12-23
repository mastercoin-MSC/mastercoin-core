//! Canonical wire encoding for one `PrivateTransfer`, carried in the
//! witness stacks of P2WSH inputs (issue #751, consensus slice 1).
//!
//! Layout (all integers big-endian, no trailing bytes allowed):
//! ```text
//! "MCPT" || version u8 (=1) || network u8 || asset u32 || mode u8
//! || delta_amount u64 || bound_flag u8 [|| bound_account 33]
//! || merkle_root 32 || nullifiers 2x32 || new_commitments 2x32
//! || shield_flag u8 [|| from 33 || nonce u64 || signature 64]
//! || memo_len u16 || memo || proof_len u32 || proof
//! ```
//! Decoding fails closed on any truncation, oversize length, unknown
//! tag, or trailing byte.

use mastercoin_ledger_core::{
    LedgerNetwork, PrivateDeltaMode, PrivateTransfer, PrivateTransferStatement, ShieldAuth,
    MAX_ENCRYPTED_MEMO_BYTES, MAX_STARK_PROOF_BYTES,
};

pub const WIRE_MAGIC: &[u8; 4] = b"MCPT";
pub const WIRE_VERSION: u8 = 1;
/// Fixed part: magic4+ver1+net1+asset4+mode1+delta8+flag1+root32+nf64+cm64+flag1.
const FIXED_MIN: usize = 4 + 1 + 1 + 4 + 1 + 8 + 1 + 32 + 64 + 64 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError)?;
        let s = self.buf.get(self.pos..end).ok_or(DecodeError)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn arr32(&mut self) -> Result<[u8; 32], DecodeError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn arr33(&mut self) -> Result<[u8; 33], DecodeError> {
        Ok(self.take(33)?.try_into().unwrap())
    }
    fn done(&self) -> bool {
        self.pos == self.buf.len()
    }
}

pub fn encode(network: LedgerNetwork, pt: &PrivateTransfer) -> Vec<u8> {
    let st = &pt.statement;
    let mut out = Vec::with_capacity(FIXED_MIN + 105 + pt.stark_proof.len());
    out.extend_from_slice(WIRE_MAGIC);
    out.push(WIRE_VERSION);
    out.push(network.tag_byte());
    out.extend_from_slice(&st.asset.to_be_bytes());
    out.push(st.mode.tag_byte());
    out.extend_from_slice(&st.delta_amount.to_be_bytes());
    match st.bound_account {
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&st.merkle_root);
    out.extend_from_slice(&st.nullifiers[0]);
    out.extend_from_slice(&st.nullifiers[1]);
    out.extend_from_slice(&st.new_commitments[0]);
    out.extend_from_slice(&st.new_commitments[1]);
    match &pt.shield_auth {
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a.from);
            out.extend_from_slice(&a.nonce.to_be_bytes());
            out.extend_from_slice(&a.signature);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(pt.encrypted_memos.len() as u16).to_be_bytes());
    out.extend_from_slice(&pt.encrypted_memos);
    out.extend_from_slice(&(pt.stark_proof.len() as u32).to_be_bytes());
    out.extend_from_slice(&pt.stark_proof);
    out
}

pub fn decode(buf: &[u8]) -> Result<(LedgerNetwork, PrivateTransfer), DecodeError> {
    if buf.len() < FIXED_MIN + 2 + 4 {
        return Err(DecodeError);
    }
    let mut r = Reader { buf, pos: 0 };
    if r.take(4)? != WIRE_MAGIC {
        return Err(DecodeError);
    }
    if r.u8()? != WIRE_VERSION {
        return Err(DecodeError);
    }
    let network = LedgerNetwork::from_tag_byte(r.u8()?).ok_or(DecodeError)?;
    let asset = r.u32()?;
    let mode = PrivateDeltaMode::from_tag_byte(r.u8()?).ok_or(DecodeError)?;
    let delta_amount = r.u64()?;
    let bound_account = match r.u8()? {
        0 => None,
        1 => Some(r.arr33()?),
        _ => return Err(DecodeError),
    };
    let merkle_root = r.arr32()?;
    let nullifiers = [r.arr32()?, r.arr32()?];
    let new_commitments = [r.arr32()?, r.arr32()?];
    let shield_auth = match r.u8()? {
        0 => None,
        1 => {
            let from = r.arr33()?;
            let nonce = r.u64()?;
            let signature: [u8; 64] = r.take(64)?.try_into().unwrap();
            Some(ShieldAuth { from, nonce, signature })
        }
        _ => return Err(DecodeError),
    };
    let memo_len = r.u16()? as usize;
    if memo_len > MAX_ENCRYPTED_MEMO_BYTES {
        return Err(DecodeError);
    }
    let encrypted_memos = r.take(memo_len)?.to_vec();
    let proof_len = r.u32()? as usize;
    if proof_len > MAX_STARK_PROOF_BYTES {
        return Err(DecodeError);
    }
    let stark_proof = r.take(proof_len)?.to_vec();
    if !r.done() {
        return Err(DecodeError);
    }
    Ok((
        network,
        PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode,
                delta_amount,
                bound_account,
                merkle_root,
                nullifiers,
                new_commitments,
            },
            shield_auth,
            stark_proof,
            encrypted_memos,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> PrivateTransfer {
        PrivateTransfer {
            statement: PrivateTransferStatement {
                asset: 1,
                mode: PrivateDeltaMode::Transfer,
                delta_amount: 0,
                bound_account: None,
                merkle_root: [1u8; 32],
                nullifiers: [[2u8; 32], [3u8; 32]],
                new_commitments: [[4u8; 32], [5u8; 32]],
            },
            shield_auth: None,
            stark_proof: vec![9u8; 10],
            encrypted_memos: Vec::new(),
        }
    }
    #[test]
    fn roundtrip_and_fail_closed() {
        let pt = sample();
        let bytes = encode(LedgerNetwork::Regtest, &pt);
        let (net, back) = decode(&bytes).expect("decode");
        assert_eq!(net, LedgerNetwork::Regtest);
        assert_eq!(back, pt);
        assert!(decode(&bytes[..bytes.len() - 1]).is_err(), "truncated refuses");
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode(&extra).is_err(), "trailing byte refuses");
        let mut bad = bytes;
        bad[0] = b'X';
        assert!(decode(&bad).is_err(), "bad magic refuses");
    }
}
