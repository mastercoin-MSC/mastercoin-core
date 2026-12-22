//! Proof wire format: fixed-size binary, strict parsing.
//!
//! Every count in the format is a protocol constant (128 rows, 331
//! columns, 5 OOD points, 7 quotient chunks, 5 FRI folds, 34
//! queries), so a valid proof has exactly `PROOF_LEN` bytes; the
//! parser rejects any other length and any non-canonical field
//! word. No length prefixes are trusted from the wire.

use crate::air::{FRI_FINAL_EVALS, FRI_FOLDS, NUM_OOD_POINTS, NUM_QUOTIENT_CHUNKS, TRACE_WIDTH};
use crate::field::BabyBear;
use crate::params::FRI_NUM_QUERIES;
use mastercoin_ledger_core::LedgerError;

pub const PROOF_MAGIC: &[u8; 8] = b"MCSTARK1";
pub const PROOF_VERSION: u8 = 1;
pub const TRACE_PATH_LEN: usize = 11; // log2(2048)
pub const QUOTIENT_PATH_LEN: usize = 11;

/// FRI pair-tree path length at layer `l` (domain halves each fold).
pub const fn fri_path_len(layer: usize) -> usize {
    10 - layer
}

pub const PROOF_LEN: usize = 8
    + 1
    + 32 // trace root
    + 32 // quotient root
    + NUM_OOD_POINTS * 2 * TRACE_WIDTH * 4
    + NUM_OOD_POINTS * NUM_QUOTIENT_CHUNKS * 4
    + FRI_FOLDS * 32
    + FRI_FINAL_EVALS * 4
    + 8 // pow nonce
    + FRI_NUM_QUERIES
        * (TRACE_WIDTH * 4
            + 16
            + TRACE_PATH_LEN * 32
            + NUM_QUOTIENT_CHUNKS * 4
            + QUOTIENT_PATH_LEN * 32
            + (8 + 10 * 32)
            + (8 + 9 * 32)
            + (8 + 8 * 32)
            + (8 + 7 * 32)
            + (8 + 6 * 32));

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryOpening {
    pub trace_row: Vec<BabyBear>,
    pub trace_salt: [u8; 16],
    pub trace_path: Vec<[u8; 32]>,
    pub quotient_row: Vec<BabyBear>,
    pub quotient_path: Vec<[u8; 32]>,
    /// Per FRI layer: the opened pair `(f(x), f(-x))` and its path.
    pub fri_pairs: Vec<([BabyBear; 2], Vec<[u8; 32]>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProof {
    pub trace_root: [u8; 32],
    pub quotient_root: [u8; 32],
    /// `[point][0 = at z, 1 = at omega*z][column]`.
    pub ood_trace: Vec<[Vec<BabyBear>; 2]>,
    pub ood_quotient: Vec<Vec<BabyBear>>,
    pub fri_roots: Vec<[u8; 32]>,
    pub fri_final: Vec<BabyBear>,
    pub pow_nonce: u64,
    pub queries: Vec<QueryOpening>,
}

fn push_field(out: &mut Vec<u8>, f: BabyBear) {
    out.extend_from_slice(&f.to_bytes());
}

fn push_hash(out: &mut Vec<u8>, h: &[u8; 32]) {
    out.extend_from_slice(h);
}

impl StarkProof {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROOF_LEN);
        out.extend_from_slice(PROOF_MAGIC);
        out.push(PROOF_VERSION);
        push_hash(&mut out, &self.trace_root);
        push_hash(&mut out, &self.quotient_root);
        for point in &self.ood_trace {
            for slot in point {
                for f in slot {
                    push_field(&mut out, *f);
                }
            }
        }
        for point in &self.ood_quotient {
            for f in point {
                push_field(&mut out, *f);
            }
        }
        for root in &self.fri_roots {
            push_hash(&mut out, root);
        }
        for f in &self.fri_final {
            push_field(&mut out, *f);
        }
        out.extend_from_slice(&self.pow_nonce.to_be_bytes());
        for q in &self.queries {
            for f in &q.trace_row {
                push_field(&mut out, *f);
            }
            out.extend_from_slice(&q.trace_salt);
            for h in &q.trace_path {
                push_hash(&mut out, h);
            }
            for f in &q.quotient_row {
                push_field(&mut out, *f);
            }
            for h in &q.quotient_path {
                push_hash(&mut out, h);
            }
            for (pair, path) in &q.fri_pairs {
                push_field(&mut out, pair[0]);
                push_field(&mut out, pair[1]);
                for h in path {
                    push_hash(&mut out, h);
                }
            }
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<StarkProof, LedgerError> {
        if bytes.len() != PROOF_LEN {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut r = Reader { bytes, pos: 0 };
        if r.take(8)? != PROOF_MAGIC.as_slice() {
            return Err(LedgerError::InvalidStarkProof);
        }
        if r.byte()? != PROOF_VERSION {
            return Err(LedgerError::InvalidStarkProof);
        }
        let trace_root = r.hash()?;
        let quotient_root = r.hash()?;
        let mut ood_trace = Vec::with_capacity(NUM_OOD_POINTS);
        for _ in 0..NUM_OOD_POINTS {
            let at_z = r.fields(TRACE_WIDTH)?;
            let at_wz = r.fields(TRACE_WIDTH)?;
            ood_trace.push([at_z, at_wz]);
        }
        let mut ood_quotient = Vec::with_capacity(NUM_OOD_POINTS);
        for _ in 0..NUM_OOD_POINTS {
            ood_quotient.push(r.fields(NUM_QUOTIENT_CHUNKS)?);
        }
        let mut fri_roots = Vec::with_capacity(FRI_FOLDS);
        for _ in 0..FRI_FOLDS {
            fri_roots.push(r.hash()?);
        }
        let fri_final = r.fields(FRI_FINAL_EVALS)?;
        let pow_nonce = r.u64_be()?;
        let mut queries = Vec::with_capacity(FRI_NUM_QUERIES);
        for _ in 0..FRI_NUM_QUERIES {
            let trace_row = r.fields(TRACE_WIDTH)?;
            let salt_bytes = r.take(16)?;
            let mut trace_salt = [0u8; 16];
            trace_salt.copy_from_slice(salt_bytes);
            let trace_path = r.hashes(TRACE_PATH_LEN)?;
            let quotient_row = r.fields(NUM_QUOTIENT_CHUNKS)?;
            let quotient_path = r.hashes(QUOTIENT_PATH_LEN)?;
            let mut fri_pairs = Vec::with_capacity(FRI_FOLDS);
            for layer in 0..FRI_FOLDS {
                let a = r.field()?;
                let b = r.field()?;
                let path = r.hashes(fri_path_len(layer))?;
                fri_pairs.push(([a, b], path));
            }
            queries.push(QueryOpening {
                trace_row,
                trace_salt,
                trace_path,
                quotient_row,
                quotient_path,
                fri_pairs,
            });
        }
        if r.pos != bytes.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(StarkProof {
            trace_root,
            quotient_root,
            ood_trace,
            ood_quotient,
            fri_roots,
            fri_final,
            pow_nonce,
            queries,
        })
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if self.pos + n > self.bytes.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }

    fn hash(&mut self) -> Result<[u8; 32], LedgerError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Ok(out)
    }

    fn hashes(&mut self, n: usize) -> Result<Vec<[u8; 32]>, LedgerError> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.hash()?);
        }
        Ok(out)
    }

    fn field(&mut self) -> Result<BabyBear, LedgerError> {
        let b = self.take(4)?;
        let w = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        BabyBear::from_canonical(w).ok_or(LedgerError::InvalidStarkProof)
    }

    fn fields(&mut self, n: usize) -> Result<Vec<BabyBear>, LedgerError> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.field()?);
        }
        Ok(out)
    }

    fn u64_be(&mut self) -> Result<u64, LedgerError> {
        let b = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(b);
        Ok(u64::from_be_bytes(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_ledger_core::MAX_STARK_PROOF_BYTES;

    #[test]
    fn proof_len_fits_intake_cap() {
        assert!(PROOF_LEN <= MAX_STARK_PROOF_BYTES, "PROOF_LEN={PROOF_LEN}");
        // Layout arithmetic pinned from the design prototype.
        assert_eq!(PROOF_LEN, 129_205);
    }

    #[test]
    fn parse_rejects_wrong_lengths_and_noncanonical_words() {
        assert!(StarkProof::parse(&[]).is_err());
        assert!(StarkProof::parse(&vec![0u8; PROOF_LEN - 1]).is_err());
        assert!(StarkProof::parse(&vec![0u8; PROOF_LEN + 1]).is_err());
        // Right length, wrong magic.
        assert!(StarkProof::parse(&vec![0u8; PROOF_LEN]).is_err());
        // Right magic, but a field word of p in the first OOD slot.
        let mut bytes = vec![0u8; PROOF_LEN];
        bytes[0..8].copy_from_slice(PROOF_MAGIC);
        bytes[8] = PROOF_VERSION;
        let first_field = 9 + 32 + 32;
        bytes[first_field..first_field + 4].copy_from_slice(&crate::field::P.to_be_bytes());
        assert!(StarkProof::parse(&bytes).is_err());
    }
}
