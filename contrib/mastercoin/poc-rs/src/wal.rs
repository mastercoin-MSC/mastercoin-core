//! Durable append-only WAL for shielded pool transcripts + 40-byte `MSC1` L1 checkpoint codec.
//!
//! Frame layout:
//!   `magic ("MCWL", 4 B) || record_len (u32 BE, 4 B) || payload (record_len B) || sha256(payload) (32 B)`
//! Truncated trailing frames (e.g. crash mid-write) are safely detected and ignored on replay.

#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::sha256::sha256;

pub const WAL_MAGIC: [u8; 4] = *b"MCWL";
pub const CHECKPOINT_MAGIC: [u8; 4] = *b"MSC1";
pub const CHECKPOINT_PAYLOAD_LEN: usize = 40;

/// Encode a 40-byte L1 `OP_RETURN` state-root checkpoint (`"MSC1" || epoch_u32_be || state_root_32`).
pub fn encode_checkpoint_opreturn(epoch: u32, state_root: &[u8; 32]) -> [u8; CHECKPOINT_PAYLOAD_LEN] {
    let mut out = [0u8; CHECKPOINT_PAYLOAD_LEN];
    out[0..4].copy_from_slice(&CHECKPOINT_MAGIC);
    out[4..8].copy_from_slice(&epoch.to_be_bytes());
    out[8..40].copy_from_slice(state_root);
    out
}

/// Decode a 40-byte `MSC1` L1 checkpoint payload.
pub fn decode_checkpoint_opreturn(data: &[u8]) -> Result<(u32, [u8; 32]), String> {
    if data.len() != CHECKPOINT_PAYLOAD_LEN {
        return Err(format!("invalid checkpoint length {}", data.len()));
    }
    if data[0..4] != CHECKPOINT_MAGIC {
        return Err("invalid checkpoint magic (expected MSC1)".to_string());
    }
    let epoch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[8..40]);
    Ok((epoch, root))
}

/// Append a single checksummed record to `path` and fsync.
pub fn append_wal_record(path: &Path, payload: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("wal open failed: {}", e))?;
    let digest = sha256(payload);
    let len_be = (payload.len() as u32).to_be_bytes();
    file.write_all(&WAL_MAGIC)
        .and_then(|_| file.write_all(&len_be))
        .and_then(|_| file.write_all(payload))
        .and_then(|_| file.write_all(&digest))
        .and_then(|_| file.sync_data())
        .map_err(|e| format!("wal write/sync failed: {}", e))
}

/// Replay all valid checksummed records from `path`, tolerating an incomplete trailing frame.
/// Returns `(records, truncated_tail_bytes)`.
pub fn replay_wal(path: &Path) -> Result<(Vec<Vec<u8>>, usize), String> {
    let mut file = File::open(path).map_err(|e| format!("wal open failed: {}", e))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| format!("wal read failed: {}", e))?;

    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            return Ok((records, data.len() - pos));
        }
        if data[pos..pos + 4] != WAL_MAGIC {
            return Err(format!("corrupt WAL magic at offset {}", pos));
        }
        let len = u32::from_be_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]) as usize;
        let frame_end = pos.saturating_add(8).saturating_add(len).saturating_add(32);
        if frame_end > data.len() {
            return Ok((records, data.len() - pos));
        }
        let payload = &data[pos + 8..pos + 8 + len];
        let stored_hash = &data[pos + 8 + len..frame_end];
        let computed = sha256(payload);
        if stored_hash != computed {
            return Err(format!("WAL checksum mismatch at offset {}", pos));
        }
        records.push(payload.to_vec());
        pos = frame_end;
    }
    Ok((records, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wal_append_replay_and_torn_tail_recovery() {
        let tmp = std::env::temp_dir().join("mastercoin_poc_rs_wal_test.bin");
        let _ = std::fs::remove_file(&tmp);

        append_wal_record(&tmp, b"record-1").unwrap();
        append_wal_record(&tmp, b"record-2-longer").unwrap();

        let (recs, tail) = replay_wal(&tmp).unwrap();
        assert_eq!(tail, 0);
        assert_eq!(recs, vec![b"record-1".to_vec(), b"record-2-longer".to_vec()]);

        // Simulate torn crash write at tail
        let mut f = OpenOptions::new().append(true).open(&tmp).unwrap();
        f.write_all(&WAL_MAGIC).unwrap();
        f.write_all(&100u32.to_be_bytes()).unwrap();
        f.write_all(b"partial").unwrap();
        drop(f);

        let (recs2, tail2) = replay_wal(&tmp).unwrap();
        assert_eq!(recs2.len(), 2);
        assert_eq!(tail2, 4 + 4 + 7);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_msc1_checkpoint_codec() {
        let root = [0xabu8; 32];
        let enc = encode_checkpoint_opreturn(42, &root);
        assert_eq!(enc.len(), 40);
        let (ep, dec_root) = decode_checkpoint_opreturn(&enc).unwrap();
        assert_eq!(ep, 42);
        assert_eq!(dec_root, root);
    }
}
