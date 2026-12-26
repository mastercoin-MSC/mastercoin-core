//! Ductor ↔ Bitcoin L1 / Mastercoin `AnyData` (Type 200) Witness Anchor & RFC 9162 §2.1 Verifier.
//!
//! Bridges `ductor-io/ductor` selective-disclosure settlement journal proofs
//! (`ledger-selective-receipt-v1` / `receipt-batch/v1`, issues `#217`, `#228`, `#261`, `#262`)
//! to **Bitcoin L1** via live Mastercoin `MSC_TYPE_ANYDATA = 200` `OP_RETURN` anchors —
//! working on Bitcoin mainnet today with zero parked consensus features, zero external
//! dependencies, and zero private receipt/customer/property data on-chain.
//!
//! ## RFC 9162 §2.1 Parity with Ductor Go (`receipt_merkle.go`)
//! - Leaf hash: `SHA-256("\x00sj-chain-hash-v1\n" || chain_hash_lowercase_hex)`
//! - Internal node: `SHA-256(0x01 || left[32] || right[32])`
//! - Non-padded split: `k = largest power of 2 strictly less than count`
//! - Window bound: `1 <= count <= 50_000` (`MAX_DUCTOR_WITNESS_WINDOW`)
//!
//! ## On-Chain `DCAN` v1 Wire Layout (65 bytes inside `AnyData` Type 200)
//! ```text
//! [0..4]   magic          = b"DCAN" (0x44 0x43 0x41 0x4E)
//! [4]      version        = 0x01
//! [5..13]  epoch_seq      = u64 big-endian (>= 1, monotonic batch/window sequence)
//! [13..17] entry_count    = u32 big-endian (1..=50_000)
//! [17..49] merkle_root    = 32-byte RFC 9162 §2.1 SHA-256 root
//! [49..65] profile_digest = 16-byte SHA-256 prefix of witnessing profile/manifest
//! ```
//! Total Class C payload: `4 B ("omni") + 4 B (ver=0, type=200) + 65 B = 73 B` push
//! (`75 B` `scriptPubKey` <= `83 B` standard Bitcoin Core `MAX_OP_RETURN_RELAY`).

use crate::error::WireError;
use crate::hash::sha256;
use crate::hex;
use crate::payload::OmniPayload;
use crate::script::{
    extract_tx_omni_class_c_payload, omni_class_c_script, parse_omni_class_c_script,
};
use crate::tx::Transaction;

/// 4-byte protocol magic `"DCAN"` (`0x44 0x43 0x41 0x4E`) inside `MSC_TYPE_ANYDATA = 200`.
pub const DUCTOR_ANCHOR_MAGIC: [u8; 4] = *b"DCAN";

/// Protocol version (`0x01`).
pub const DUCTOR_ANCHOR_VERSION: u8 = 1;

/// Exact byte length of a `DCAN` v1 `AnyData` body (`4 + 1 + 8 + 4 + 32 + 16 = 65` bytes).
pub const DUCTOR_ANCHOR_LEN: usize = 65;

/// Ductor's exact leaf domain prefix from `settlementjournal/receipt_merkle.go`.
pub const DUCTOR_MERKLE_LEAF_PREFIX: &[u8] = b"\x00sj-chain-hash-v1\n";

/// Ductor's internal node domain byte (RFC 9162 §2.1).
pub const DUCTOR_MERKLE_NODE_PREFIX: u8 = 0x01;

/// Maximum entries in one Ductor selective-disclosure witness window
/// (matches `maxReceiptProofEntries = 50_000` in Ductor).
pub const MAX_DUCTOR_WITNESS_WINDOW: usize = 50_000;

/// Canonical Ductor selective-disclosure profile identifier.
pub const DUCTOR_SELECTIVE_PROFILE_V1: &str = "ledger-selective-receipt-v1";

/// Canonical Ductor batch-witnessing profile identifier (`#228`).
pub const DUCTOR_BATCH_PROFILE_V1: &str = "receipt-batch/v1";

/// Returns true iff `s` is a canonical 64-char lowercase ASCII hex SHA-256 digest
/// (matches Ductor's `isChainHash` — rejects uppercase hex).
pub fn is_canonical_chain_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Largest power of two strictly less than `count` (RFC 9162 §2.1, matches `receiptMerkleSplit`).
pub fn ductor_merkle_split(count: usize) -> Result<usize, WireError> {
    if count < 2 {
        return Err(WireError::InvalidPayload(format!(
            "ductor_merkle_split requires count >= 2, got {count}"
        )));
    }
    let bit_len = (usize::BITS - (count - 1).leading_zeros()) as usize;
    Ok(1usize << (bit_len - 1))
}

/// Compute Ductor's RFC 9162 §2.1 leaf hash:
/// `SHA-256("\x00sj-chain-hash-v1\n" || chain_hash)`.
pub fn ductor_merkle_leaf(chain_hash: &str) -> Result<[u8; 32], WireError> {
    if !is_canonical_chain_hash(chain_hash) {
        return Err(WireError::InvalidHex(
            "Ductor chain_hash must be 64 lowercase hex characters".to_string(),
        ));
    }
    let mut buf = Vec::with_capacity(DUCTOR_MERKLE_LEAF_PREFIX.len() + 64);
    buf.extend_from_slice(DUCTOR_MERKLE_LEAF_PREFIX);
    buf.extend_from_slice(chain_hash.as_bytes());
    Ok(sha256(&buf))
}

/// Compute Ductor's RFC 9162 §2.1 internal node hash:
/// `SHA-256(0x01 || left[32] || right[32])`.
pub fn ductor_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = [0u8; 1 + 64];
    data[0] = DUCTOR_MERKLE_NODE_PREFIX;
    data[1..33].copy_from_slice(left);
    data[33..65].copy_from_slice(right);
    sha256(&data)
}

fn merkle_root_from_leaves(leaves: &[[u8; 32]]) -> Result<[u8; 32], WireError> {
    if leaves.len() == 1 {
        return Ok(leaves[0]);
    }
    let k = ductor_merkle_split(leaves.len())?;
    let left = merkle_root_from_leaves(&leaves[..k])?;
    let right = merkle_root_from_leaves(&leaves[k..])?;
    Ok(ductor_merkle_node(&left, &right))
}

fn merkle_path_from_leaves(leaves: &[[u8; 32]], index: usize) -> Result<Vec<String>, WireError> {
    if leaves.len() == 1 {
        return Ok(Vec::new());
    }
    let k = ductor_merkle_split(leaves.len())?;
    if index < k {
        let mut p = merkle_path_from_leaves(&leaves[..k], index)?;
        let right = merkle_root_from_leaves(&leaves[k..])?;
        p.push(hex::encode(&right));
        Ok(p)
    } else {
        let mut p = merkle_path_from_leaves(&leaves[k..], index - k)?;
        let left = merkle_root_from_leaves(&leaves[..k])?;
        p.push(hex::encode(&left));
        Ok(p)
    }
}

/// Build the RFC 9162 §2.1 Merkle root over an ordered slice of canonical Ductor chain hashes.
pub fn ductor_merkle_root(chain_hashes: &[&str]) -> Result<[u8; 32], WireError> {
    if chain_hashes.is_empty() || chain_hashes.len() > MAX_DUCTOR_WITNESS_WINDOW {
        return Err(WireError::InvalidPayload(format!(
            "Ductor witness window must have 1..={MAX_DUCTOR_WITNESS_WINDOW} entries, got {}",
            chain_hashes.len()
        )));
    }
    let leaves: Vec<[u8; 32]> = chain_hashes
        .iter()
        .map(|h| ductor_merkle_leaf(h))
        .collect::<Result<Vec<_>, _>>()?;
    merkle_root_from_leaves(&leaves)
}

/// Build the ordered sibling inclusion path for `index` in a Ductor RFC 9162 §2.1 tree.
pub fn ductor_merkle_path(chain_hashes: &[&str], index: usize) -> Result<Vec<String>, WireError> {
    if chain_hashes.is_empty() || chain_hashes.len() > MAX_DUCTOR_WITNESS_WINDOW {
        return Err(WireError::InvalidPayload(format!(
            "Ductor witness window must have 1..={MAX_DUCTOR_WITNESS_WINDOW} entries, got {}",
            chain_hashes.len()
        )));
    }
    if index >= chain_hashes.len() {
        return Err(WireError::InvalidPayload(format!(
            "receipt leaf index {index} is outside witness window of size {}",
            chain_hashes.len()
        )));
    }
    let leaves: Vec<[u8; 32]> = chain_hashes
        .iter()
        .map(|h| ductor_merkle_leaf(h))
        .collect::<Result<Vec<_>, _>>()?;
    merkle_path_from_leaves(&leaves, index)
}

/// Reconstruct the RFC 9162 §2.1 root from `(index, count, leaf, path)`.
/// Byte-for-byte equivalent to Ductor's `receiptMerklePathRoot`.
pub fn ductor_merkle_path_root(
    index: usize,
    count: usize,
    leaf: [u8; 32],
    path: &[&str],
) -> Result<[u8; 32], WireError> {
    if count == 0 || count > MAX_DUCTOR_WITNESS_WINDOW {
        return Err(WireError::InvalidPayload(format!(
            "invalid Ductor witness window count {count}"
        )));
    }
    if index >= count {
        return Err(WireError::InvalidPayload(
            "receipt leaf is outside the witness window".to_string(),
        ));
    }
    if count == 1 && path.is_empty() {
        return Ok(leaf);
    }
    if count == 1 || path.is_empty() {
        return Err(WireError::InvalidPayload(
            "invalid receipt Merkle path length".to_string(),
        ));
    }
    let last = path.len() - 1;
    let sib_hex = path[last];
    if !is_canonical_chain_hash(sib_hex) {
        return Err(WireError::InvalidHex(
            "invalid receipt Merkle sibling hash".to_string(),
        ));
    }
    let sib_vec = hex::decode(sib_hex)?;
    let mut sibling = [0u8; 32];
    sibling.copy_from_slice(&sib_vec);

    let k = ductor_merkle_split(count)?;
    if index < k {
        let inner = ductor_merkle_path_root(index, k, leaf, &path[..last])?;
        Ok(ductor_merkle_node(&inner, &sibling))
    } else {
        let inner = ductor_merkle_path_root(index - k, count - k, leaf, &path[..last])?;
        Ok(ductor_merkle_node(&sibling, &inner))
    }
}

/// Verify that `chain_hash` at `index` in a window of `count` entries hashes via `path`
/// to `expected_root` under Ductor's RFC 9162 §2.1 rules.
pub fn verify_ductor_merkle_path(
    index: usize,
    count: usize,
    chain_hash: &str,
    path: &[&str],
    expected_root: &[u8; 32],
) -> Result<(), WireError> {
    let leaf = ductor_merkle_leaf(chain_hash)?;
    let computed = ductor_merkle_path_root(index, count, leaf, path)?;
    if &computed != expected_root {
        return Err(WireError::InvalidPayload(format!(
            "Ductor Merkle root mismatch: computed {}, expected {}",
            hex::encode(&computed),
            hex::encode(expected_root)
        )));
    }
    Ok(())
}

/// Compute the canonical 16-byte profile digest (`SHA-256(profile_name)[..16]`)
/// embedded in `DuctorL1Anchor`.
pub fn ductor_profile_digest(profile_name: &str) -> [u8; 16] {
    let full = sha256(profile_name.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Compact, zero-PII Bitcoin L1 witness anchor for a Ductor receipt batch (`DCAN` v1).
///
/// Rides inside `MSC_TYPE_ANYDATA = 200` (`65 B` body -> `75 B` Class C `OP_RETURN`),
/// live on Bitcoin mainnet today with zero parked features and zero private metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuctorL1Anchor {
    /// Monotonic batch / UTC window sequence (`>= 1`).
    pub epoch_seq: u64,
    /// Number of leaves committed in this witness window (`1..=50_000`).
    pub entry_count: u32,
    /// 32-byte RFC 9162 §2.1 Merkle root.
    pub merkle_root: [u8; 32],
    /// 16-byte SHA-256 prefix of the witnessing profile or manifest fingerprint.
    pub profile_digest: [u8; 16],
}

impl DuctorL1Anchor {
    pub fn validate(&self) -> Result<(), WireError> {
        if self.epoch_seq == 0 {
            return Err(WireError::InvalidPayload(
                "DCAN epoch_seq must be >= 1".to_string(),
            ));
        }
        if self.entry_count == 0 || (self.entry_count as usize) > MAX_DUCTOR_WITNESS_WINDOW {
            return Err(WireError::InvalidPayload(format!(
                "DCAN entry_count must be in 1..={MAX_DUCTOR_WITNESS_WINDOW}, got {}",
                self.entry_count
            )));
        }
        if self.merkle_root == [0u8; 32] {
            return Err(WireError::InvalidPayload(
                "DCAN merkle_root must not be all zeros".to_string(),
            ));
        }
        Ok(())
    }

    /// Encode to the canonical 65-byte `AnyData` payload body.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut out = Vec::with_capacity(DUCTOR_ANCHOR_LEN);
        out.extend_from_slice(&DUCTOR_ANCHOR_MAGIC);
        out.push(DUCTOR_ANCHOR_VERSION);
        out.extend_from_slice(&self.epoch_seq.to_be_bytes());
        out.extend_from_slice(&self.entry_count.to_be_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&self.profile_digest);
        debug_assert_eq!(out.len(), DUCTOR_ANCHOR_LEN);
        Ok(out)
    }

    /// Decode and strictly validate a 65-byte `DCAN` v1 `AnyData` body.
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.len() != DUCTOR_ANCHOR_LEN {
            return Err(WireError::InvalidPayload(format!(
                "DCAN payload must be {DUCTOR_ANCHOR_LEN} bytes, got {}",
                data.len()
            )));
        }
        if data[0..4] != DUCTOR_ANCHOR_MAGIC {
            return Err(WireError::InvalidPayload("invalid DCAN magic".to_string()));
        }
        if data[4] != DUCTOR_ANCHOR_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported DCAN version {}",
                data[4]
            )));
        }
        let epoch_seq = u64::from_be_bytes(data[5..13].try_into().unwrap());
        let entry_count = u32::from_be_bytes(data[13..17].try_into().unwrap());
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&data[17..49]);
        let mut profile_digest = [0u8; 16];
        profile_digest.copy_from_slice(&data[49..65]);
        let anchor = Self {
            epoch_seq,
            entry_count,
            merkle_root,
            profile_digest,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    /// Wrap into `OmniPayload::AnyData` (`MSC_TYPE_ANYDATA = 200`).
    pub fn to_anydata_payload(&self) -> Result<OmniPayload, WireError> {
        Ok(OmniPayload::AnyData {
            data: self.encode()?,
        })
    }

    /// Extract a `DuctorL1Anchor` if `payload` is an `AnyData` carrying `"DCAN"`.
    pub fn from_anydata_payload(payload: &OmniPayload) -> Option<Result<Self, WireError>> {
        match payload {
            OmniPayload::AnyData { data }
                if data.len() >= 4 && data[0..4] == DUCTOR_ANCHOR_MAGIC =>
            {
                Some(Self::decode(data))
            }
            _ => None,
        }
    }

    /// Encode directly to a standard Bitcoin L1 Class C `OP_RETURN` `scriptPubKey`
    /// (`75` bytes, strictly within `83`-byte standard relay policy).
    pub fn to_op_return_script(&self) -> Result<Vec<u8>, WireError> {
        let omni_bytes = self.to_anydata_payload()?.encode();
        omni_class_c_script(&omni_bytes, true)
    }

    /// Decode a `DuctorL1Anchor` from a Bitcoin L1 Class C `OP_RETURN` `scriptPubKey`.
    pub fn from_op_return_script(script: &[u8]) -> Result<Self, WireError> {
        let omni_bytes = parse_omni_class_c_script(script).ok_or_else(|| {
            WireError::InvalidPayload("script is not an Omni Class C OP_RETURN".to_string())
        })?;
        let payload = OmniPayload::decode(omni_bytes)?;
        match Self::from_anydata_payload(&payload) {
            Some(res) => res,
            None => Err(WireError::InvalidPayload(
                "Omni payload is not a DCAN AnyData anchor".to_string(),
            )),
        }
    }

    /// Extract a `DuctorL1Anchor` from a Bitcoin L1 `Transaction`, if present.
    pub fn from_transaction(tx: &Transaction) -> Option<Result<Self, WireError>> {
        let (_, omni_bytes) = extract_tx_omni_class_c_payload(tx)?;
        let payload = match OmniPayload::decode(&omni_bytes) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        Self::from_anydata_payload(&payload)
    }

    /// Verify a disclosed Ductor journal entry directly against this Bitcoin L1 anchor.
    pub fn verify_entry_inclusion(
        &self,
        index: usize,
        chain_hash: &str,
        path: &[&str],
    ) -> Result<(), WireError> {
        self.validate()?;
        verify_ductor_merkle_path(
            index,
            self.entry_count as usize,
            chain_hash,
            path,
            &self.merkle_root,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::MAX_OP_RETURN_RELAY;
    use crate::tx::TxOut;

    fn synthetic_chain_hash(i: usize) -> String {
        hex::encode(&sha256(format!("ductor-conformance-entry-{i}").as_bytes()))
    }

    #[test]
    fn rfc9162_trees_for_sizes_1_2_3_4_5_7_and_negative_cases() {
        // Pinned roots cross-verified byte-for-byte against ductor-io/ductor Go
        // settlementjournal/receipt_merkle.go (issue #261 fixture).
        let pinned_roots: &[(usize, &str)] = &[
            (
                1,
                "4197876c89b6b9e3588ae7dfbbcddc6235541cd63f77d39103533b715b0ac4f9",
            ),
            (
                2,
                "6959e6831a5ad38c642d5fd86be31f96fa78f2dbd85ddfc14b879fc380a7dc49",
            ),
            (
                3,
                "32c74c1605fdaa4807d717fb4c658c39b48f30b7232401f4344314d7d2db7682",
            ),
            (
                4,
                "1dadfa25a9a0db7d759160ff7666539afb8d35dd9e4e22e443340c3db5314122",
            ),
            (
                5,
                "21a8834b38c56b6db7b26379c8357586a665e9d24993f00a6ea805bf73df3d32",
            ),
            (
                7,
                "1af72a3a24eebbd68afb94da0bd3e884a550d4725f5fefbca993fbc72dfc2069",
            ),
        ];

        for &(n, expected_root_hex) in pinned_roots {
            let owned: Vec<String> = (1..=n).map(synthetic_chain_hash).collect();
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            let root = ductor_merkle_root(&refs).expect("root");
            assert_eq!(
                hex::encode(&root),
                expected_root_hex,
                "pinned RFC 9162 root drifted for n={n}"
            );

            for idx in 0..n {
                let path_owned = ductor_merkle_path(&refs, idx).expect("path");
                let path_refs: Vec<&str> = path_owned.iter().map(String::as_str).collect();
                verify_ductor_merkle_path(idx, n, refs[idx], &path_refs, &root)
                    .expect("valid inclusion path must verify");

                // Negative: mutated leaf must fail
                let mut bad_leaf = owned[idx].clone();
                let flipped = if bad_leaf.starts_with('0') { '1' } else { '0' };
                bad_leaf.replace_range(0..1, &flipped.to_string());
                assert!(
                    verify_ductor_merkle_path(idx, n, &bad_leaf, &path_refs, &root).is_err(),
                    "mutated leaf must fail for n={n}, idx={idx}"
                );

                // Negative: uppercase hex must fail (canonical lowercase only)
                let upper = owned[idx].to_ascii_uppercase();
                if upper != owned[idx] {
                    assert!(
                        verify_ductor_merkle_path(idx, n, &upper, &path_refs, &root).is_err(),
                        "uppercase chain_hash must be rejected"
                    );
                }

                // Negative: uppercase sibling hash in path must fail
                if let Some(first_sib) = path_owned.first() {
                    let upper_sib = first_sib.to_ascii_uppercase();
                    if upper_sib != *first_sib {
                        let mut bad_path = path_owned.clone();
                        bad_path[0] = upper_sib;
                        let bad_refs: Vec<&str> = bad_path.iter().map(String::as_str).collect();
                        assert!(
                            verify_ductor_merkle_path(idx, n, refs[idx], &bad_refs, &root).is_err(),
                            "uppercase sibling hash must be rejected"
                        );
                    }
                }

                // Negative: index out of window must fail
                assert!(
                    verify_ductor_merkle_path(n, n, refs[idx], &path_refs, &root).is_err(),
                    "out-of-window index must be rejected"
                );
            }

            // Negative: wrong path length (extra sibling for n=1, missing sibling for n>1)
            if n == 1 {
                let bogus = hex::encode(&[0xaa; 32]);
                assert!(verify_ductor_merkle_path(0, 1, refs[0], &[&bogus], &root).is_err());
            } else {
                assert!(verify_ductor_merkle_path(0, n, refs[0], &[], &root).is_err());
            }
        }
    }

    #[test]
    fn verifies_real_ductor_v13_selective_proof_over_bitcoin_l1_dcan_anchor() {
        // Exact checked-in selective-disclosure proof V13 from
        // ductor-io/ductor/tests/conformance/receipts/testdata/public.json
        // (first_seq=1, anchor seq=5 => window count=5, receipt ledger_head_seq=4).
        let v13_root_vec =
            hex::decode("0d7be24cc222790f9c2a6dc1ee4d1a2991fdab65a52f7e43421dbfa6b26f93cf")
                .expect("valid hex");
        let mut v13_root = [0u8; 32];
        v13_root.copy_from_slice(&v13_root_vec);

        let receipt_chain_hash =
            "75407d112c9c3499f1d0f98e61356e719baf4fe4c032fdd70120752f2bfb2ab2";
        let receipt_path = [
            "04dfbe64e97ccf940c7d5a8c7e4531c4bd3efc6ccf92fd25c73f63e32399a518",
            "c6c43145e8367abba42557e14baf799dc170da75e73e116fea2828d7048c9c9d",
            "083e1f3571f5976e1031fe22de557c138df1fbf40a34e36f3b990418543e9736",
        ];

        let anchor_chain_hash =
            "6c4e7b3e0cadc32b17a33eb75c2cf4e85b2eb25948465406ee7739fb3433100d";
        let anchor_path = [
            "cc37ed245136b28dd09e4cc4f404ed5d19bc051c4de716ce8002006aafacc951",
        ];

        // Commit Ductor's real V13 Merkle root into a standard Bitcoin L1 Class C OP_RETURN
        let l1_anchor = DuctorL1Anchor {
            epoch_seq: 1,
            entry_count: 5,
            merkle_root: v13_root,
            profile_digest: ductor_profile_digest(DUCTOR_SELECTIVE_PROFILE_V1),
        };
        let script = l1_anchor.to_op_return_script().expect("encode L1 anchor");
        assert_eq!(script.len(), 75);
        assert!(script.len() <= MAX_OP_RETURN_RELAY);

        let decoded = DuctorL1Anchor::from_op_return_script(&script).expect("decode L1 anchor");
        assert_eq!(decoded, l1_anchor);

        // Verify both receipt head (seq 4 -> index 3) and anchor head (seq 5 -> index 4)
        decoded
            .verify_entry_inclusion(3, receipt_chain_hash, &receipt_path)
            .expect("real Ductor V13 receipt_path must verify against Bitcoin L1 anchor");
        decoded
            .verify_entry_inclusion(4, anchor_chain_hash, &anchor_path)
            .expect("real Ductor V13 anchor_path must verify against Bitcoin L1 anchor");

        // Negative: tampered first sibling (Ductor conformance case V14) must fail
        let bad_receipt_path = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            receipt_path[1],
            receipt_path[2],
        ];
        assert!(decoded
            .verify_entry_inclusion(3, receipt_chain_hash, &bad_receipt_path)
            .is_err());

        // Negative: empty anchor path (Ductor conformance case V15) must fail
        assert!(decoded
            .verify_entry_inclusion(4, anchor_chain_hash, &[])
            .is_err());
    }

    #[test]
    fn leaf_and_node_domain_separation_prevents_second_preimage() {
        let h1 = synthetic_chain_hash(1);
        let h2 = synthetic_chain_hash(2);
        let l1 = ductor_merkle_leaf(&h1).unwrap();
        let l2 = ductor_merkle_leaf(&h2).unwrap();
        let node = ductor_merkle_node(&l1, &l2);

        // Domain-confused hash with 0x00 instead of 0x01 MUST differ (N10)
        let mut confused = [0u8; 65];
        confused[0] = 0x00;
        confused[1..33].copy_from_slice(&l1);
        confused[33..65].copy_from_slice(&l2);
        let confused_hash = sha256(&confused);
        assert_eq!(
            hex::encode(&confused_hash),
            "11e55dfcb2ab7b7af4536d6f6653a2f0fa1bd9d97862fdcc36f6d3da586b0d94"
        );
        assert_ne!(confused_hash, node);

        // Mutating an unrelated earlier entry (N09) changes the 5-leaf root
        let mut ch5: Vec<String> = (1..=5).map(synthetic_chain_hash).collect();
        let entry4 = ch5[4].clone();
        let p4 = {
            let orig_refs: Vec<&str> = ch5.iter().map(String::as_str).collect();
            ductor_merkle_path(&orig_refs, 4).unwrap()
        };
        let p4_refs: Vec<&str> = p4.iter().map(String::as_str).collect();
        let flipped = if ch5[0].starts_with('0') { '1' } else { '0' };
        ch5[0].replace_range(0..1, &flipped.to_string());
        let mut_refs: Vec<&str> = ch5.iter().map(String::as_str).collect();
        let mut_root = ductor_merkle_root(&mut_refs).unwrap();
        assert_eq!(
            hex::encode(&mut_root),
            "cc81c76d8602dce4d1832e4105d93bedba4e36cfac4e5caf7aa927edb7619a65"
        );
        assert!(verify_ductor_merkle_path(4, 5, &entry4, &p4_refs, &mut_root).is_err());
    }

    #[test]
    fn dcan_l1_anchor_fits_standard_relay_and_verifies_disclosed_entry_end_to_end() {
        let owned: Vec<String> = (1..=7).map(synthetic_chain_hash).collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let root = ductor_merkle_root(&refs).unwrap();

        let anchor = DuctorL1Anchor {
            epoch_seq: 42,
            entry_count: 7,
            merkle_root: root,
            profile_digest: ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1),
        };

        let script = anchor.to_op_return_script().expect("encode OP_RETURN");
        // 1B OP_RETURN + 1B push73 + 4B "omni" + 4B (v0,t200) + 65B DCAN = 75B <= 83B
        assert_eq!(script.len(), 75);
        assert!(script.len() <= MAX_OP_RETURN_RELAY);

        let decoded = DuctorL1Anchor::from_op_return_script(&script).expect("decode OP_RETURN");
        assert_eq!(decoded, anchor);

        // Round-trip through a Bitcoin L1 Transaction
        let tx = Transaction {
            version: 2,
            inputs: Vec::new(),
            outputs: vec![TxOut {
                value: 0,
                script_pubkey: script,
            }],
            lock_time: 0,
        };
        let from_tx = DuctorL1Anchor::from_transaction(&tx)
            .expect("present")
            .expect("valid DCAN");
        assert_eq!(from_tx, anchor);

        // Verify disclosed entry #4 directly against the decoded Bitcoin L1 anchor
        let path_owned = ductor_merkle_path(&refs, 4).unwrap();
        let path_refs: Vec<&str> = path_owned.iter().map(String::as_str).collect();
        from_tx
            .verify_entry_inclusion(4, refs[4], &path_refs)
            .expect("disclosed entry must verify against Bitcoin L1 anchor");

        // Non-DCAN AnyData payloads must be ignored cleanly (None), not errored
        let other_anydata = OmniPayload::AnyData {
            data: b"OTHER_PROTOCOL_PAYLOAD".to_vec(),
        };
        assert!(DuctorL1Anchor::from_anydata_payload(&other_anydata).is_none());

        // Malformed DCAN AnyData payloads must fail closed (Some(Err))
        let malformed_dcan = OmniPayload::AnyData {
            data: b"DCAN\x01truncated".to_vec(),
        };
        assert!(matches!(
            DuctorL1Anchor::from_anydata_payload(&malformed_dcan),
            Some(Err(_))
        ));

        // Negative: tampered anchor fields rejected
        let mut raw = anchor.encode().unwrap();
        raw[4] = 2; // unsupported version
        assert!(DuctorL1Anchor::decode(&raw).is_err());

        let mut bad_zero_epoch = anchor.clone();
        bad_zero_epoch.epoch_seq = 0;
        assert!(bad_zero_epoch.encode().is_err());
        assert!(bad_zero_epoch.verify_entry_inclusion(4, refs[4], &path_refs).is_err());

        let mut bad_count = anchor.clone();
        bad_count.entry_count = (MAX_DUCTOR_WITNESS_WINDOW as u32) + 1;
        assert!(bad_count.encode().is_err());

        let mut bad_zero_root = anchor.clone();
        bad_zero_root.merkle_root = [0u8; 32];
        assert!(bad_zero_root.encode().is_err());
    }
}
