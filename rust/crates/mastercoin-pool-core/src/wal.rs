//! The ONE WAL record enum (POOL-CORE-SPEC §1.3).
//!
//! Frame: `magic ("MCPW", 4B) || len_u32_be || payload || sha256(payload)`.
//! Payload: `tag_u8 || fields` with the fixed big-endian encoding below.
//! Tags are unique and never reused. Decoding is strict: unknown tags,
//! trailing bytes, bad checksums, and torn tails are all hard errors —
//! this module never truncates or skips bytes to "recover".

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use mastercoin_wire::hash::sha256;
use mastercoin_wire::{CanonicalDepositKey, CanonicalOutpoint};

use crate::{ForceExit, Height, NoteOutput, PegIn, PoolError, Spend, SpendInput, Transition, Unshield, VaultBinding};

pub const WAL_MAGIC: [u8; 4] = *b"MCPW";
pub const MAX_WAL_RECORD_LEN: usize = 16 * 1024 * 1024;
/// Bounds untrusted vector counts read from a WAL payload.
pub const MAX_SPEND_INPUTS: usize = 1024;
pub const MAX_SPEND_OUTPUTS: usize = 1024;

pub const TAG_PEG_IN: u8 = 0x01;
pub const TAG_SPEND: u8 = 0x02;
pub const TAG_FORCE_EXIT: u8 = 0x03;
pub const TAG_UNSHIELD: u8 = 0x04;
pub const TAG_UNWIND: u8 = 0x05;
pub const TAG_HALT: u8 = 0x06;

/// Every durable state change, and nothing else. One tag per variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalRecord {
    PegIn(PegIn),
    Spend(Spend),
    ForceExit(ForceExit),
    Unshield(Unshield),
    Unwind { to_height: Height },
    Halt { height: Height },
}

impl WalRecord {
    pub fn from_transition(t: &Transition) -> Self {
        match t {
            Transition::PegIn(p) => WalRecord::PegIn(p.clone()),
            Transition::Spend(s) => WalRecord::Spend(s.clone()),
            Transition::ForceExit(f) => WalRecord::ForceExit(f.clone()),
            Transition::Unshield(u) => WalRecord::Unshield(u.clone()),
            Transition::Unwind { to_height } => WalRecord::Unwind { to_height: *to_height },
            Transition::Halt { height } => WalRecord::Halt { height: *height },
        }
    }

    pub fn into_transition(self) -> Transition {
        match self {
            WalRecord::PegIn(p) => Transition::PegIn(p),
            WalRecord::Spend(s) => Transition::Spend(s),
            WalRecord::ForceExit(f) => Transition::ForceExit(f),
            WalRecord::Unshield(u) => Transition::Unshield(u),
            WalRecord::Unwind { to_height } => Transition::Unwind { to_height },
            WalRecord::Halt { height } => Transition::Halt { height },
        }
    }

    pub fn tag(&self) -> u8 {
        match self {
            WalRecord::PegIn(_) => TAG_PEG_IN,
            WalRecord::Spend(_) => TAG_SPEND,
            WalRecord::ForceExit(_) => TAG_FORCE_EXIT,
            WalRecord::Unshield(_) => TAG_UNSHIELD,
            WalRecord::Unwind { .. } => TAG_UNWIND,
            WalRecord::Halt { .. } => TAG_HALT,
        }
    }
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_outpoint(out: &mut Vec<u8>, o: &CanonicalOutpoint) {
    out.extend_from_slice(&o.to_bytes());
}
fn put_deposit(out: &mut Vec<u8>, d: &CanonicalDepositKey) {
    out.extend_from_slice(&d.to_bytes());
}
fn put_binding(out: &mut Vec<u8>, b: &VaultBinding) {
    put_outpoint(out, &b.vault);
    out.extend_from_slice(&b.holder_pubkey);
    put_u32(out, b.cltv_height);
    put_u64(out, b.denomination);
}
fn put_inputs(out: &mut Vec<u8>, inputs: &[SpendInput]) {
    put_u32(out, inputs.len() as u32);
    for i in inputs {
        put_u64(out, i.note_index);
        out.extend_from_slice(&i.nullifier);
    }
}
fn put_outputs(out: &mut Vec<u8>, outputs: &[NoteOutput]) {
    put_u32(out, outputs.len() as u32);
    for o in outputs {
        out.extend_from_slice(&o.commitment);
        put_u32(out, o.asset);
        put_u64(out, o.amount);
    }
}

impl WalRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.tag()];
        match self {
            WalRecord::PegIn(p) => {
                put_u32(&mut out, p.height);
                put_deposit(&mut out, &p.deposit);
                put_u32(&mut out, p.asset);
                put_u64(&mut out, p.amount);
                out.extend_from_slice(&p.commitment);
                match &p.vault {
                    Some(b) => {
                        out.push(1);
                        put_binding(&mut out, b);
                    }
                    None => out.push(0),
                }
            }
            WalRecord::Spend(s) => {
                put_u32(&mut out, s.height);
                put_inputs(&mut out, &s.inputs);
                put_outputs(&mut out, &s.outputs);
                out.extend_from_slice(&s.link_token);
                out.extend_from_slice(&s.proof);
            }
            WalRecord::ForceExit(f) => {
                put_u32(&mut out, f.height);
                put_u64(&mut out, f.note_index);
                out.extend_from_slice(&f.nullifier);
                put_outpoint(&mut out, &f.vault);
                out.extend_from_slice(&f.holder_pubkey);
                out.push(u8::from(f.vault_spent));
                put_u64(&mut out, f.amount);
                out.extend_from_slice(&f.destination);
            }
            WalRecord::Unshield(u) => {
                put_u32(&mut out, u.height);
                put_inputs(&mut out, &u.inputs);
                put_u32(&mut out, u.asset);
                put_u64(&mut out, u.amount);
                out.extend_from_slice(&u.destination);
                out.extend_from_slice(&u.link_token);
                out.extend_from_slice(&u.proof);
            }
            WalRecord::Unwind { to_height } => put_u32(&mut out, *to_height),
            WalRecord::Halt { height } => put_u32(&mut out, *height),
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Strict decoding
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PoolError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.bytes.len())
            .ok_or_else(|| PoolError::CorruptWal("truncated WAL payload".into()))?;
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, PoolError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, PoolError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, PoolError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn arr32(&mut self) -> Result<[u8; 32], PoolError> {
        let mut a = [0u8; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(a)
    }
    fn arr20(&mut self) -> Result<[u8; 20], PoolError> {
        let mut a = [0u8; 20];
        a.copy_from_slice(self.take(20)?);
        Ok(a)
    }
    fn arr33(&mut self) -> Result<[u8; 33], PoolError> {
        let mut a = [0u8; 33];
        a.copy_from_slice(self.take(33)?);
        Ok(a)
    }
    fn outpoint(&mut self) -> Result<CanonicalOutpoint, PoolError> {
        CanonicalOutpoint::from_bytes(self.take(36)?)
            .map_err(|e| PoolError::CorruptWal(format!("bad outpoint: {e}")))
    }
    fn deposit(&mut self) -> Result<CanonicalDepositKey, PoolError> {
        let tag = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PoolError::CorruptWal("missing deposit key".into()))?;
        let len = match tag {
            CanonicalDepositKey::TAG_OMNI_TX => CanonicalDepositKey::OMNI_TX_ENCODED_LEN,
            CanonicalDepositKey::TAG_BTC_OUTPOINT => {
                CanonicalDepositKey::BTC_OUTPOINT_ENCODED_LEN
            }
            _ => return Err(PoolError::CorruptWal("bad deposit key tag".into())),
        };
        CanonicalDepositKey::from_bytes(self.take(len)?)
            .map_err(|e| PoolError::CorruptWal(format!("bad deposit key: {e}")))
    }
    fn binding(&mut self) -> Result<VaultBinding, PoolError> {
        Ok(VaultBinding {
            vault: self.outpoint()?,
            holder_pubkey: self.arr33()?,
            cltv_height: self.u32()?,
            denomination: self.u64()?,
        })
    }
    fn inputs(&mut self) -> Result<Vec<SpendInput>, PoolError> {
        let n = self.u32()? as usize;
        if n > MAX_SPEND_INPUTS {
            return Err(PoolError::CorruptWal("spend input count over cap".into()));
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(SpendInput { note_index: self.u64()?, nullifier: self.arr32()? });
        }
        Ok(v)
    }
    fn outputs(&mut self) -> Result<Vec<NoteOutput>, PoolError> {
        let n = self.u32()? as usize;
        if n > MAX_SPEND_OUTPUTS {
            return Err(PoolError::CorruptWal("spend output count over cap".into()));
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(NoteOutput {
                commitment: self.arr32()?,
                asset: self.u32()?,
                amount: self.u64()?,
            });
        }
        Ok(v)
    }
    fn boolean(&mut self) -> Result<bool, PoolError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(PoolError::CorruptWal("non-canonical bool in WAL".into())),
        }
    }
    fn finish(&self) -> Result<(), PoolError> {
        if self.pos != self.bytes.len() {
            return Err(PoolError::CorruptWal("trailing bytes in WAL payload".into()));
        }
        Ok(())
    }
}

impl WalRecord {
    pub fn decode(payload: &[u8]) -> Result<Self, PoolError> {
        let mut c = Cursor { bytes: payload, pos: 0 };
        let tag = c.u8()?;
        let rec = match tag {
            TAG_PEG_IN => {
                let height = c.u32()?;
                let deposit = c.deposit()?;
                let asset = c.u32()?;
                let amount = c.u64()?;
                let commitment = c.arr32()?;
                let vault = if c.boolean()? { Some(c.binding()?) } else { None };
                WalRecord::PegIn(PegIn { height, deposit, asset, amount, commitment, vault })
            }
            TAG_SPEND => WalRecord::Spend(Spend {
                height: c.u32()?,
                inputs: c.inputs()?,
                outputs: c.outputs()?,
                link_token: c.arr32()?,
                proof: c.arr32()?,
            }),
            TAG_FORCE_EXIT => {
                let height = c.u32()?;
                let note_index = c.u64()?;
                let nullifier = c.arr32()?;
                let vault = c.outpoint()?;
                let holder_pubkey = c.arr33()?;
                let vault_spent = c.boolean()?;
                let amount = c.u64()?;
                let destination = c.arr20()?;
                WalRecord::ForceExit(ForceExit {
                    height,
                    note_index,
                    nullifier,
                    vault,
                    holder_pubkey,
                    vault_spent,
                    amount,
                    destination,
                })
            }
            TAG_UNSHIELD => {
                let height = c.u32()?;
                let inputs = c.inputs()?;
                let asset = c.u32()?;
                let amount = c.u64()?;
                let destination = c.arr20()?;
                let link_token = c.arr32()?;
                let proof = c.arr32()?;
                WalRecord::Unshield(Unshield {
                    height,
                    inputs,
                    asset,
                    amount,
                    destination,
                    link_token,
                    proof,
                })
            }
            TAG_UNWIND => WalRecord::Unwind { to_height: c.u32()? },
            TAG_HALT => WalRecord::Halt { height: c.u32()? },
            other => {
                return Err(PoolError::CorruptWal(format!(
                    "unknown WAL record tag 0x{other:02x}"
                )))
            }
        };
        c.finish()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------
// Framed file append / replay. Replay refuses ANY corrupt or torn byte.
// ---------------------------------------------------------------------------

/// Append one framed, checksummed record and `sync_all` before returning.
pub fn append_wal_record(path: &Path, rec: &WalRecord) -> Result<(), PoolError> {
    let payload = rec.encode();
    if payload.len() > MAX_WAL_RECORD_LEN {
        return Err(PoolError::Wal("WAL payload over size cap".into()));
    }
    let mut frame = Vec::with_capacity(8 + payload.len() + 32);
    frame.extend_from_slice(&WAL_MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&sha256(&payload));
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| PoolError::Wal(format!("WAL open failed: {e}")))?;
    f.write_all(&frame)
        .and_then(|_| f.sync_all())
        .map_err(|e| PoolError::Wal(format!("WAL write/sync failed: {e}")))?;
    Ok(())
}

/// Read every record. A torn tail, bad magic, bad checksum, oversized
/// length, or undecodable payload is a hard `CorruptWal` error: startup
/// must refuse, never silently truncate to the last good frame.
pub fn read_wal_records(path: &Path) -> Result<Vec<WalRecord>, PoolError> {
    let bytes = std::fs::read(path).map_err(|e| PoolError::Wal(format!("WAL read failed: {e}")))?;
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rem = bytes.len() - pos;
        if rem < 8 {
            return Err(PoolError::CorruptWal(format!(
                "torn WAL tail: {rem} trailing byte(s) at offset {pos}"
            )));
        }
        if bytes[pos..pos + 4] != WAL_MAGIC {
            return Err(PoolError::CorruptWal(format!("bad WAL magic at offset {pos}")));
        }
        let len =
            u32::from_be_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]])
                as usize;
        if len > MAX_WAL_RECORD_LEN {
            return Err(PoolError::CorruptWal(format!(
                "WAL record length {len} over cap at offset {pos}"
            )));
        }
        let frame_len = 8usize
            .checked_add(len)
            .and_then(|x| x.checked_add(32))
            .ok_or_else(|| PoolError::CorruptWal("WAL frame length overflow".into()))?;
        if rem < frame_len {
            return Err(PoolError::CorruptWal(format!(
                "torn WAL tail: frame at offset {pos} needs {frame_len} bytes, {rem} present"
            )));
        }
        let payload = &bytes[pos + 8..pos + 8 + len];
        let stored = &bytes[pos + 8 + len..pos + frame_len];
        if sha256(payload) != stored {
            return Err(PoolError::CorruptWal(format!(
                "WAL checksum mismatch at offset {pos}"
            )));
        }
        records.push(WalRecord::decode(payload)?);
        pos += frame_len;
    }
    Ok(records)
}
